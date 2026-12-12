package main

import (
	"bufio"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const maxLoggedBody = 8 << 20 // bytes of each body kept in the log

var errBlocked = errors.New("destination is this host or a private network")

// mitmProxy is the VM's only way out: an HTTP proxy that logs every exchange
// and intercepts HTTPS with a certificate authority made for this run. The
// CA's private key exists only in this process's memory.
type mitmProxy struct {
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	caPEM   []byte
	leafKey *ecdsa.PrivateKey // shared by all leaf certificates
	leafMu  sync.Mutex
	leaves  map[string]*tls.Certificate

	redact  bool
	blocked map[netip.Addr]bool // this machine's own addresses
	dialer  *net.Dialer
	plain   *http.Transport // for requests that are not inside a CONNECT tunnel
	emit    func(httpRecord)
	nextID  atomic.Int64
}

func newMITMProxy(redact bool, emit func(httpRecord)) (*mitmProxy, error) {
	p := &mitmProxy{redact: redact, emit: emit, leaves: map[string]*tls.Certificate{}, blocked: map[netip.Addr]bool{}}
	var err error
	if p.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	if p.leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "ratgpt run CA", Organization: []string{"ratgpt"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &p.caKey.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	if p.caCert, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	p.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipnet.IP); ok {
					p.blocked[ip.Unmap()] = true
				}
			}
		}
	}
	// The check runs on the address actually being connected to, after name
	// resolution, so a name cannot resolve to one thing for the check and
	// another for the connection.
	p.dialer = &net.Dialer{Timeout: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !p.allowed(ap.Addr().Unmap()) {
			return errBlocked
		}
		return nil
	}}
	p.plain = &http.Transport{DialContext: p.dialer.DialContext, DisableCompression: true}
	return p, nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// allowed reports whether the proxy may connect to ip: only public
// addresses that are not this machine's own.
func (p *mitmProxy) allowed(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!cgnat.Contains(ip) && !p.blocked[ip]
}

func randomSerial() *big.Int {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		panic(err) // the system random source failed
	}
	return serial
}

// leaf returns a certificate for host signed by the run's CA.
func (p *mitmProxy) leaf(host string) (*tls.Certificate, error) {
	p.leafMu.Lock()
	defer p.leafMu.Unlock()
	if cert := p.leaves[host]; cert != nil {
		return cert, nil
	}
	template := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.caCert, &p.leafKey.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: p.leafKey}
	p.leaves[host] = cert
	return cert, nil
}

// serve handles proxy connections from l until it is closed.
func (p *mitmProxy) serve(l net.Listener) error {
	server := &http.Server{Handler: http.HandlerFunc(p.handle), ReadHeaderTimeout: time.Minute}
	return server.Serve(l)
}

func (p *mitmProxy) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.connect(w, r)
	case r.URL.IsAbs():
		p.forwarder(r.URL.Scheme, r.URL.Host, p.plain).ServeHTTP(w, r)
	default:
		http.Error(w, "this is the ratgpt proxy", http.StatusBadRequest)
	}
}

func (p *mitmProxy) note(kind, host string, err error) {
	record := httpRecord{TS: unixSeconds(time.Now()), Kind: kind, Host: host}
	if err != nil {
		record.Error = err.Error()
	}
	p.emit(record)
}

// connect handles a CONNECT tunnel: TLS inside it is intercepted, anything
// else is relayed as it is.
func (p *mitmProxy) connect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	upstream, err := p.dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		if errors.Is(err, errBlocked) {
			p.note("blocked", target, errBlocked)
			http.Error(w, "ratgpt: "+errBlocked.Error(), http.StatusForbidden)
		} else {
			p.note("upstream_failed", target, err)
			http.Error(w, "ratgpt: "+err.Error(), http.StatusBadGateway)
		}
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	raw, buffered, err := hijacker.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	client := &bufferedConn{Conn: raw, reader: buffered.Reader}
	if _, err := io.WriteString(raw, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	// A TLS client speaks first, at once. Anything else, including protocols
	// where the server speaks first (ssh), is relayed as a plain tunnel.
	raw.SetReadDeadline(time.Now().Add(time.Second))
	first, err := client.reader.Peek(1)
	raw.SetReadDeadline(time.Time{})
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		client.Close()
		upstream.Close()
		return
	}
	if err != nil || first[0] != 0x16 {
		p.tunnel(client, upstream, target)
		return
	}

	// Verify the real server before vouching for it: if its certificate
	// would not pass on this host, the VM is never shown one of ours.
	upstreamTLS := tls.Client(upstream, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
	if err := upstreamTLS.HandshakeContext(r.Context()); err != nil {
		p.note("upstream_failed", target, err)
		client.Close()
		upstream.Close()
		return
	}
	clientTLS := tls.Server(client, &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" {
				return p.leaf(hello.ServerName)
			}
			return p.leaf(host)
		},
	})
	if err := clientTLS.Handshake(); err != nil {
		// The client refused our certificate: pinning, or its own trust store.
		p.note("tls_failed", target, err)
		client.Close()
		upstreamTLS.Close()
		return
	}

	// Requests inside the tunnel go out over the connection just verified,
	// and over fresh verified ones if the client needs more.
	var first1 sync.Once
	transport := &http.Transport{
		DisableCompression: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var conn net.Conn
			first1.Do(func() { conn = upstreamTLS })
			if conn != nil {
				return conn, nil
			}
			tcp, err := p.dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			fresh := tls.Client(tcp, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
			if err := fresh.HandshakeContext(ctx); err != nil {
				tcp.Close()
				return nil, err
			}
			return fresh, nil
		},
	}
	defer transport.CloseIdleConnections()
	defer first1.Do(func() { upstreamTLS.Close() }) // never used
	listener := newSingleConnListener(clientTLS)
	inner := &http.Server{
		Handler:           p.forwarder("https", target, transport),
		ReadHeaderTimeout: time.Minute,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				listener.Close()
			}
		},
	}
	inner.Serve(listener)
}

// tunnel relays a non-TLS CONNECT (ssh, say) untouched and logs its size.
func (p *mitmProxy) tunnel(client, upstream net.Conn, target string) {
	var sent, received int64
	done := make(chan struct{})
	go func() {
		sent, _ = io.Copy(upstream, client)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		close(done)
	}()
	received, _ = io.Copy(client, upstream)
	client.Close()
	<-done
	upstream.Close()
	p.note("tunnel", target, fmt.Errorf("not HTTP; relayed %d bytes out, %d in", sent, received))
}

// forwarder proxies requests to host, logging each exchange. Streaming
// responses are flushed as they arrive.
func (p *mitmProxy) forwarder(scheme, host string, transport http.RoundTripper) http.Handler {
	urlHost := host
	if defaultPort := map[string]string{"https": ":443", "http": ":80"}[scheme]; defaultPort != "" {
		urlHost = strings.TrimSuffix(host, defaultPort)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = scheme
			pr.Out.URL.Host = urlHost
			pr.Out.Host = pr.In.Host
		},
		Transport:     &loggingTransport{proxy: p, next: transport},
		FlushInterval: -1,
		ErrorLog:      nil,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			status := http.StatusBadGateway
			if errors.Is(err, errBlocked) {
				status = http.StatusForbidden
			}
			http.Error(w, "ratgpt: "+err.Error(), status)
		},
	}
}

// loggingTransport records each exchange that passes through it.
type loggingTransport struct {
	proxy *mitmProxy
	next  http.RoundTripper
}

func (t *loggingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	p := t.proxy
	start := time.Now()
	record := httpRecord{
		TS: unixSeconds(start), ID: strconv.FormatInt(p.nextID.Add(1), 10),
		Method: req.Method, URL: req.URL.String(), Host: req.URL.Hostname(),
	}
	requestHeaders := p.headers(req.Header)
	requestEncoding := req.Header.Get("Content-Encoding")
	requestBody := &cappedBuffer{}
	if req.Body != nil && req.Body != http.NoBody {
		req.Body = &teeBody{ReadCloser: req.Body, to: requestBody}
	}
	// Ask only for encodings the log can decode.
	if accepted := req.Header.Get("Accept-Encoding"); accepted != "" {
		if strings.Contains(accepted, "gzip") {
			req.Header.Set("Accept-Encoding", "gzip")
		} else {
			req.Header.Del("Accept-Encoding")
		}
	}

	finish := func(resp *http.Response, body *cappedBuffer, err error) {
		record.Request = &httpMessage{Headers: requestHeaders, Body: makeBody(requestBody, requestEncoding)}
		record.Duration = time.Since(start).Seconds()
		if err != nil {
			record.Error = err.Error()
		}
		if resp != nil {
			record.Response = &httpMessage{
				Headers:  p.headers(resp.Header),
				Body:     makeBody(body, resp.Header.Get("Content-Encoding")),
				Status:   resp.StatusCode,
				Reason:   strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)+" "),
				Streamed: strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream"),
			}
		}
		p.emit(record)
	}

	resp, err := t.next.RoundTrip(req)
	if err != nil {
		if errors.Is(err, errBlocked) {
			p.note("blocked", req.URL.Host, errBlocked)
		}
		finish(nil, nil, err)
		return nil, err
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// A WebSocket or similar: the proxy relays it, its messages are not parsed.
		finish(resp, nil, nil)
		return resp, nil
	}
	captured := &cappedBuffer{}
	resp.Body = &loggedBody{ReadCloser: resp.Body, to: captured, done: func(err error) { finish(resp, captured, err) }}
	return resp, nil
}

// headers copies h for the log, hiding credentials unless asked not to.
func (p *mitmProxy) headers(h http.Header) [][]string {
	var out [][]string
	for name, values := range h {
		lower := strings.ToLower(name)
		secret := p.redact && (lower == "authorization" || lower == "proxy-authorization" ||
			lower == "cookie" || lower == "set-cookie" || strings.Contains(lower, "token") ||
			strings.Contains(lower, "secret") || strings.HasSuffix(lower, "-key"))
		for _, value := range values {
			if secret {
				value = value[:min(len(value), 12)] + "...[redacted]"
			}
			out = append(out, []string{name, value})
		}
	}
	return out
}

// cappedBuffer keeps the first maxLoggedBody bytes written to it and counts
// the rest.
type cappedBuffer struct {
	data  []byte
	total int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.total += len(p)
	if room := maxLoggedBody - len(b.data); room > 0 {
		b.data = append(b.data, p[:min(len(p), room)]...)
	}
	return len(p), nil
}

// makeBody turns captured bytes into a log entry, undoing gzip or deflate.
func makeBody(b *cappedBuffer, encoding string) *httpBody {
	if b == nil || b.total == 0 {
		return nil
	}
	data := b.data
	var decoder io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip":
		if r, err := gzip.NewReader(strings.NewReader(string(data))); err == nil {
			decoder = r
		}
	case "deflate":
		if r, err := zlib.NewReader(strings.NewReader(string(data))); err == nil {
			decoder = r
		}
	}
	if decoder != nil {
		// A truncated capture decodes as far as it goes.
		data, _ = io.ReadAll(io.LimitReader(decoder, maxLoggedBody))
	}
	body := &httpBody{Size: len(data), Truncated: b.total > len(b.data)}
	if utf8.Valid(data) {
		body.Text = string(data)
	} else {
		body.Base64 = base64.StdEncoding.EncodeToString(data)
	}
	return body
}

// teeBody copies what is read from a request body.
type teeBody struct {
	io.ReadCloser
	to io.Writer
}

func (b *teeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.to.Write(p[:n])
	return n, err
}

// loggedBody copies a response body as the client reads it and reports once
// when it ends or is abandoned.
type loggedBody struct {
	io.ReadCloser
	to   io.Writer
	once sync.Once
	done func(error)
}

func (b *loggedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.to.Write(p[:n])
	if err == io.EOF {
		b.once.Do(func() { b.done(nil) })
	} else if err != nil {
		b.once.Do(func() { b.done(err) })
	}
	return n, err
}

func (b *loggedBody) Close() error {
	b.once.Do(func() { b.done(errors.New("the client stopped reading before the end")) })
	return b.ReadCloser.Close()
}

// bufferedConn is a hijacked connection together with the bytes the HTTP
// server had already read from it.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// singleConnListener hands one existing connection to an http.Server.
type singleConnListener struct {
	conn   chan net.Conn
	closed chan struct{}
	once   sync.Once
	addr   net.Addr
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	l := &singleConnListener{conn: make(chan net.Conn, 1), closed: make(chan struct{}), addr: conn.LocalAddr()}
	l.conn <- conn
	return l
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conn:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.addr }
