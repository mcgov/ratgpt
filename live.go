package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

// liveEvent is one entry of the live view's stream.
type liveEvent struct {
	Seq  int64           `json:"seq"`
	TS   float64         `json:"ts"`
	Kind string          `json:"kind"` // exec, connect, listen, file, net, http, llm
	Data json.RawMessage `json:"data"`
	// detail is fetched on demand: for http, the full record with bodies.
	detail []byte
}

func (e liveEvent) cost() int64 { return int64(len(e.Data) + len(e.detail) + 64) }

// hub is the in-memory record of a run: a ring of events and a ring of raw
// syscall lines, each bounded in bytes, oldest dropped first.
type hub struct {
	mu       sync.Mutex
	events   []liveEvent
	size     int64
	limit    int64
	seq      int64
	dropped  int64
	changed  chan struct{} // closed and replaced on every publish
	raw      []string
	rawSize  int64
	rawLimit int64
}

// newHub splits limit bytes between events (three quarters) and raw syscall
// lines.
func newHub(limit int64) *hub {
	return &hub{limit: limit / 4 * 3, rawLimit: limit / 4, changed: make(chan struct{})}
}

func (h *hub) publish(kind string, ts float64, data any, detail []byte) int64 {
	encoded, err := json.Marshal(data)
	if err != nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	ev := liveEvent{Seq: h.seq, TS: ts, Kind: kind, Data: encoded, detail: detail}
	h.events = append(h.events, ev)
	h.size += ev.cost()
	for h.size > h.limit && len(h.events) > 1 {
		h.size -= h.events[0].cost()
		h.events[0] = liveEvent{} // release the bodies
		h.events = h.events[1:]
		h.dropped++
	}
	close(h.changed)
	h.changed = make(chan struct{})
	return ev.Seq
}

// since returns the events after seq, and a channel closed on the next
// publish.
func (h *hub) since(seq int64) ([]liveEvent, <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	i := sort.Search(len(h.events), func(i int) bool { return h.events[i].Seq > seq })
	return append([]liveEvent(nil), h.events[i:]...), h.changed
}

func (h *hub) detail(seq int64) ([]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	i := sort.Search(len(h.events), func(i int) bool { return h.events[i].Seq >= seq })
	if i == len(h.events) || h.events[i].Seq != seq || h.events[i].detail == nil {
		return nil, false
	}
	return h.events[i].detail, true
}

func (h *hub) addRaw(line string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.raw = append(h.raw, line)
	h.rawSize += int64(len(line) + 16)
	for h.rawSize > h.rawLimit && len(h.raw) > 1 {
		h.rawSize -= int64(len(h.raw[0]) + 16)
		h.raw[0] = ""
		h.raw = h.raw[1:]
	}
}

// rawTail returns the newest n raw syscall lines containing filter.
func (h *hub) rawTail(n int, filter string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for i := len(h.raw) - 1; i >= 0 && len(out) < n; i-- {
		if filter == "" || strings.Contains(h.raw[i], filter) {
			out = append(out, h.raw[i])
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (h *hub) droppedCount() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped
}

// endOfInput reports whether a read error just means the source is finished:
// end of file, or the deadline set to stop reading a FIFO.
func endOfInput(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, os.ErrClosed)
}

// ingestTrace reads strace output line by line into the hub, copying it to
// tee if that is not nil.
func (h *hub) ingestTrace(r io.Reader, tee io.Writer) error {
	parser := newStraceParser()
	inSession := false // false while only the sshd plumbing has run
	reader := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := reader.ReadString('\n')
		if line != "" {
			if tee != nil {
				io.WriteString(tee, line)
			}
			line = strings.TrimRight(line, "\n")
			h.addRaw(line)
			if e, ok := parser.parseLine(line); ok {
				if a, ok := classify(e); ok {
					h.publishActivity(a, &inSession)
				}
			}
		}
		if err != nil {
			if endOfInput(err) {
				return nil
			}
			return err
		}
	}
}

func (h *hub) publishActivity(a activity, inSession *bool) {
	if !*inSession {
		// The session proper starts when the wrapper drops to the agent user.
		*inSession = a.kind == "exec" && len(a.argv) > 0 && a.argv[0] == "setpriv"
		return
	}
	type fileOp struct {
		PID  int    `json:"pid"`
		Op   string `json:"op"`
		Path string `json:"path"`
		To   string `json:"to,omitempty"`
	}
	switch a.kind {
	case "exec":
		line := strings.Join(a.argv, " ")
		if line == "" {
			line = a.exe
		}
		h.publish("exec", a.ts, map[string]any{"pid": a.pid, "argv": clip(line, 4000)}, nil)
	case "connect":
		if a.addr == guestProxyAddr { // every request does this; the HTTP events say more
			return
		}
		h.publish("connect", a.ts, map[string]any{"pid": a.pid, "addr": a.addr, "error": a.errno}, nil)
	case "listen":
		h.publish("listen", a.ts, map[string]any{"pid": a.pid, "addr": a.addr}, nil)
	case "open":
		switch {
		case a.write:
			h.publish("file", a.ts, fileOp{a.pid, "write", a.path, ""}, nil)
		case a.sensitive:
			h.publish("file", a.ts, fileOp{a.pid, "read-credential", a.path, ""}, nil)
		}
	case "delete":
		h.publish("file", a.ts, fileOp{a.pid, "delete", a.path, ""}, nil)
	case "rename":
		h.publish("file", a.ts, fileOp{a.pid, "rename", a.path, a.newPath}, nil)
	}
}

// ingestHTTP reads the proxy's JSON lines into the hub, copying them to tee
// if that is not nil.
func (h *hub) ingestHTTP(r io.Reader, tee io.Writer) error {
	reader := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 1 {
			if tee != nil {
				tee.Write(line)
			}
			h.publishHTTP(line)
		}
		if err != nil {
			if endOfInput(err) {
				return nil
			}
			return err
		}
	}
}

func (h *hub) publishHTTP(line []byte) {
	var r httpRecord
	if json.Unmarshal(line, &r) != nil {
		return
	}
	if !r.isExchange() {
		text := r.Error
		if r.Body != nil {
			text = clip(r.Body.Text, 300)
		}
		h.publish("net", r.TS, map[string]any{"what": r.Kind, "host": r.Host, "text": text}, nil)
		return
	}
	llm := isLLMCall(r)
	row := map[string]any{
		"method": r.Method, "url": r.URL, "error": r.Error, "llm": llm,
		"sent": r.Request.Body.size(), "received": 0, "status": 0,
	}
	if r.Response != nil {
		row["status"] = r.Response.Status
		row["received"] = r.Response.Body.size()
	}
	seq := h.publish("http", r.TS, row, line)
	if llm {
		call := parseLLMCall(r)
		call.HTTPSeq = seq
		h.publish("llm", r.TS, call, nil)
	}
}

// liveStatus is what the live view shows in its header.
type liveStatus struct {
	ID       string `json:"id"`
	Command  string `json:"command"`
	State    string `json:"state"` // starting, running, paused, exited, replay
	ExitCode *int   `json:"exit_code,omitempty"`
	Dropped  int64  `json:"dropped"`
}

// liveServer serves the live view on loopback. Every request must carry the
// token from the URL ratgpt prints.
type liveServer struct {
	hub    *hub
	token  string
	status func() liveStatus
	pause  func(ctx context.Context, paused bool) error // nil if there is no VM to pause
}

// start begins serving and returns the URL to open and a stop function.
func (s *liveServer) start() (url string, stop func(), err error) {
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	s.token = hex.EncodeToString(secret)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.guard(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
		w.Write(uiHTML)
	}))
	mux.HandleFunc("GET /api/events", s.guard(s.events))
	mux.HandleFunc("GET /api/event", s.guard(s.event))
	mux.HandleFunc("GET /api/syscalls", s.guard(s.syscalls))
	mux.HandleFunc("GET /api/status", s.guard(func(w http.ResponseWriter, _ *http.Request) {
		status := s.status()
		status.Dropped = s.hub.droppedCount()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(status)
	}))
	mux.HandleFunc("POST /api/pause", s.guard(func(w http.ResponseWriter, r *http.Request) {
		if s.pause == nil {
			http.Error(w, "nothing to pause", http.StatusConflict)
			return
		}
		if err := s.pause(r.Context(), r.URL.Query().Get("paused") == "1"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	url = fmt.Sprintf("http://%s/?t=%s", listener.Addr(), s.token)
	return url, func() { server.Close() }, nil
}

func (s *liveServer) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(s.token)) != 1 {
			http.Error(w, "missing or wrong token; use the URL ratgpt printed", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// events streams the hub as server-sent events, starting after the id the
// browser saw last.
func (s *liveServer) events(w http.ResponseWriter, r *http.Request) {
	last, _ := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64)
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	for {
		batch, changed := s.hub.since(last)
		for _, ev := range batch {
			data, _ := json.Marshal(ev)
			fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.Seq, data)
			last = ev.Seq
		}
		flusher.Flush()
		select {
		case <-changed:
		case <-r.Context().Done():
			return
		case <-time.After(20 * time.Second):
			fmt.Fprint(w, ": keepalive\n\n")
		}
	}
}

func (s *liveServer) event(w http.ResponseWriter, r *http.Request) {
	seq, _ := strconv.ParseInt(r.URL.Query().Get("seq"), 10, 64)
	detail, ok := s.hub.detail(seq)
	if !ok {
		http.Error(w, "not in the buffer", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(detail)
}

func (s *liveServer) syscalls(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n <= 0 || n > 20000 {
		n = 3000
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, line := range s.hub.rawTail(n, r.URL.Query().Get("q")) {
		io.WriteString(w, line)
		io.WriteString(w, "\n")
	}
}
