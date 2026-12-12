package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The types below mirror the JSON written by proxy/flowlog.py.

type httpBody struct {
	Size      int    `json:"size"`
	Truncated bool   `json:"truncated"`
	Text      string `json:"text"`
	Base64    string `json:"base64"`
}

type httpMessage struct {
	Headers [][]string `json:"headers"`
	Body    *httpBody  `json:"body"`
	// Response only.
	Status   int    `json:"status"`
	Reason   string `json:"reason"`
	Streamed bool   `json:"streamed"`
}

type httpRecord struct {
	TS       float64      `json:"ts"`
	ID       string       `json:"id"`
	Kind     string       `json:"kind"` // "" for an exchange, else tunnel, blocked, tls_failed, upstream_failed
	Method   string       `json:"method"`
	URL      string       `json:"url"`
	Host     string       `json:"host"`
	Request  *httpMessage `json:"request"`
	Response *httpMessage `json:"response"`
	Error    string       `json:"error"`
	Duration float64      `json:"duration"`
	Body     *httpBody    `json:"body"` // websocket message
}

func (r httpRecord) isExchange() bool { return r.Kind == "" && r.Request != nil }

func (b *httpBody) size() int {
	if b == nil {
		return 0
	}
	return b.Size
}

// loadHTTP reads http.jsonl. A missing file is an empty log; lines that do
// not parse (a write cut short) are skipped.
func loadHTTP(runDir string) ([]httpRecord, error) {
	f, err := os.Open(filepath.Join(runDir, "http.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var records []httpRecord
	reader := bufio.NewReaderSize(f, 1<<20)
	for {
		line, readErr := reader.ReadBytes('\n')
		var record httpRecord
		if len(line) > 1 && json.Unmarshal(line, &record) == nil {
			records = append(records, record)
		}
		if errors.Is(readErr, io.EOF) {
			return records, nil
		}
		if readErr != nil {
			return records, readErr
		}
	}
}

func loadSummary(runDir string) (s *summary, found bool, err error) {
	s = newSummary()
	f, err := os.Open(filepath.Join(runDir, "syscalls.log"))
	if errors.Is(err, os.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	defer f.Close()
	return s, true, parseStrace(f, s.add)
}

type count struct {
	key string
	n   int
}

// byCount orders a counter by descending count, then key.
func byCount(m map[string]int) []count {
	out := make([]count, 0, len(m))
	for k, n := range m {
		out = append(out, count{k, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].key < out[j].key
	})
	return out
}

func clip(text string, width int) string {
	text = strings.ReplaceAll(text, "\n", `\n`)
	runes := []rune(text)
	if len(runes) <= width {
		return text
	}
	return string(runes[:width-1]) + "…"
}

func head[T any](items []T, n int) []T {
	return items[:min(len(items), n)]
}

func unixSeconds(t time.Time) float64 {
	return float64(t.UnixNano()) / 1e9
}

func buildReport(runDir string) (string, error) {
	var meta runMeta
	data, err := os.ReadFile(filepath.Join(runDir, "meta.json"))
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return "", fmt.Errorf("meta.json: %w", err)
	}
	sc, haveTrace, err := loadSummary(runDir)
	if err != nil {
		return "", err
	}
	records, err := loadHTTP(runDir)
	if err != nil {
		return "", err
	}
	var exchanges, websocket []httpRecord
	notes := make(map[string]map[string]int) // kind -> host -> count
	for _, r := range records {
		switch {
		case r.isExchange():
			exchanges = append(exchanges, r)
		case r.Kind == "websocket":
			websocket = append(websocket, r)
		default:
			if notes[r.Kind] == nil {
				notes[r.Kind] = make(map[string]int)
			}
			notes[r.Kind][r.Host]++
		}
	}
	start := sc.start
	if start == 0 {
		start = unixSeconds(meta.Started)
	}

	var b strings.Builder
	add := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	add("# ratgpt run %s\n", meta.ID)
	add("- Command: `%s`", strings.Join(meta.Command, " "))
	add("- Exit code: %d, duration: %.1fs", meta.ExitCode, meta.Ended.Sub(meta.Started).Seconds())
	if meta.TracerDied {
		add("- **The tracer died during the run and the session was killed with it. " +
			"Anything started outside the session is not in the syscall log.**")
	}
	if !meta.Sudo {
		add("- The agent had no sudo")
	}
	if meta.Credential != "" {
		add("- Credential passed into the VM: %s", meta.Credential)
	}
	if meta.OutDir != "" {
		add("- VM work dir copied to: %s", meta.OutDir)
	}
	add("- Syscalls traced: %d (`%s`), processes executed: %d, HTTP exchanges: %d",
		sc.total, meta.Trace, len(sc.execs), len(exchanges))
	if !haveTrace {
		add("- **No syscall log was recorded.**")
	}

	add("\n## Commands executed\n")
	const maxExecs = 500
	// Leave out the session plumbing (sshd, the wrapper) before the first
	// drop to the agent user.
	execs := sc.execs
	for i, e := range execs {
		if len(e.argv) > 0 && e.argv[0] == "setpriv" {
			execs = execs[i+1:]
			break
		}
	}
	for _, e := range head(execs, maxExecs) {
		line := strings.Join(e.argv, " ")
		if line == "" {
			line = e.exe
		}
		add("- `+%8.3fs` pid %d: `%s`", e.ts-start, e.pid, clip(line, 300))
	}
	if extra := len(execs) - maxExecs; extra > 0 {
		add("- … %d more in syscalls.log", extra)
	}
	if len(execs) == 0 {
		add("(none)")
	}

	add("\n## Network connections (connect syscalls)\n")
	for _, c := range sc.connects {
		note := "**direct, not via proxy**"
		switch {
		case c.addr == meta.Proxy:
			note = "proxy"
		case strings.HasPrefix(c.addr, "127.") || strings.HasPrefix(c.addr, "[::1]"):
			note = "loopback"
		}
		failed := ""
		if len(c.errors) > 0 {
			var parts []string
			for _, e := range byCount(c.errors) {
				parts = append(parts, fmt.Sprintf("%s×%d", e.key, e.n))
			}
			failed = " failed: " + strings.Join(parts, ", ")
		}
		add("- %s: %d× (%s)%s", c.addr, c.count, note, failed)
	}
	if len(sc.connects) == 0 {
		add("(none)")
	}
	if len(sc.listens) > 0 {
		listens := make(map[string]int)
		for _, l := range sc.listens {
			listens[l]++
		}
		var addrs []string
		for _, l := range byCount(listens) {
			addrs = append(addrs, l.key)
		}
		add("\nListening sockets bound: %s", strings.Join(addrs, ", "))
	}

	add("\n## HTTP(S) exchanges\n")
	if len(exchanges) > 0 {
		hosts := make(map[string]int)
		for _, r := range exchanges {
			hosts[r.Host]++
		}
		var parts []string
		for _, h := range byCount(hosts) {
			parts = append(parts, fmt.Sprintf("%s (%d)", h.key, h.n))
		}
		add("Hosts: %s\n", strings.Join(parts, ", "))
		add("| time | method | url | status | sent | received |")
		add("|---|---|---|---|---|---|")
		const maxRows = 300
		for _, r := range head(exchanges, maxRows) {
			status := "error: " + clip(r.Error, 40)
			received := 0
			if r.Response != nil {
				status = fmt.Sprint(r.Response.Status)
				received = r.Response.Body.size()
			}
			add("| +%.2fs | %s | %s | %s | %d | %d |",
				r.TS-start, r.Method, clip(r.URL, 100), status, r.Request.Body.size(), received)
		}
		if extra := len(exchanges) - maxRows; extra > 0 {
			add("\n… %d more in http.jsonl", extra)
		}
	} else {
		add("(none)")
	}
	if len(websocket) > 0 {
		add("\nWebSocket messages: %d", len(websocket))
	}
	noteTitles := []struct{ kind, title string }{
		{"blocked", "Refused by the proxy (this host or a private-network address):"},
		{"tls_failed", "The client refused the interception certificate (payload not visible):"},
		{"upstream_failed", "The proxy could not reach or verify the server:"},
		{"tunnel", "Non-HTTP tunnels relayed (content not logged):"},
	}
	for _, note := range noteTitles {
		if len(notes[note.kind]) == 0 {
			continue
		}
		add("\n%s", note.title)
		for _, h := range byCount(notes[note.kind]) {
			add("- %s: %d×", h.key, h.n)
		}
	}

	add("\n## Files\n")
	if len(sc.sensitive) > 0 {
		add("Credential-like paths opened:")
		for _, p := range head(byCount(sc.sensitive), 50) {
			add("- `%s` (%d×)", p.key, p.n)
		}
		add("")
	}
	add("Opened for writing: %d distinct paths", len(sc.written))
	for _, p := range head(byCount(sc.written), 100) {
		add("- `%s` (%d×)", p.key, p.n)
	}
	if len(sc.deleted) > 0 {
		add("\nDeleted: %d", len(sc.deleted))
		for _, p := range head(sc.deleted, 100) {
			add("- `%s`", p)
		}
	}
	if len(sc.renamed) > 0 {
		add("\nRenamed: %d", len(sc.renamed))
		for _, r := range head(sc.renamed, 100) {
			add("- `%s` → `%s`", r[0], r[1])
		}
	}

	add("\n## Syscall counts\n")
	var counts []string
	for _, c := range head(byCount(sc.byName), 25) {
		counts = append(counts, fmt.Sprintf("%s %d", c.key, c.n))
	}
	if len(counts) == 0 {
		counts = []string{"(none)"}
	}
	add("%s", strings.Join(counts, ", "))

	add("\n## Raw logs\n")
	for _, name := range []string{"syscalls.log", "http.jsonl", "console.log", "meta.json"} {
		add("- %s", filepath.Join(runDir, name))
	}
	return b.String(), nil
}

// resolveRun maps a run id ("" for the latest) to its directory.
func resolveRun(name string) (string, error) {
	d, err := stateDirs()
	if err != nil {
		return "", err
	}
	if name == "" {
		name = "latest"
	}
	runDir, err := filepath.EvalSymlinks(filepath.Join(d.runs, name))
	if err != nil {
		return "", fmt.Errorf("no such run: %s", name)
	}
	return runDir, nil
}

func cmdReport(args []string) error {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	runDir, err := resolveRun(flags.Arg(0))
	if err != nil {
		return err
	}
	report, err := buildReport(runDir)
	if err != nil {
		return err
	}
	fmt.Print(report)
	return os.WriteFile(filepath.Join(runDir, "report.md"), []byte(report), 0o644)
}

func cmdHTTP(args []string) error {
	flags := flag.NewFlagSet("http", flag.ContinueOnError)
	full := flags.Bool("full", false, "include headers and bodies")
	if err := flags.Parse(args); err != nil {
		return err
	}
	runDir, err := resolveRun(flags.Arg(0))
	if err != nil {
		return err
	}
	records, err := loadHTTP(runDir)
	if err != nil {
		return err
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	printMessage := func(label string, m *httpMessage) {
		if m == nil {
			return
		}
		fmt.Fprintf(out, "  --- %s headers\n", label)
		for _, h := range m.Headers {
			fmt.Fprintf(out, "  %s\n", strings.Join(h, ": "))
		}
		if m.Body.size() == 0 {
			return
		}
		fmt.Fprintf(out, "  --- %s body (%d bytes)\n", label, m.Body.Size)
		if m.Body.Base64 != "" {
			fmt.Fprintln(out, "<binary, base64 in http.jsonl>")
		} else {
			fmt.Fprintln(out, m.Body.Text)
		}
	}
	for _, r := range records {
		if !r.isExchange() {
			text := r.Error
			if r.Body != nil {
				text = clip(r.Body.Text, 200)
			}
			fmt.Fprintf(out, "[%s] %s %s\n", r.Kind, r.Host, text)
			continue
		}
		status := r.Error
		if r.Response != nil {
			status = fmt.Sprint(r.Response.Status)
		}
		fmt.Fprintf(out, "%s %s -> %s\n", r.Method, r.URL, status)
		if *full {
			printMessage("request", r.Request)
			printMessage("response", r.Response)
			fmt.Fprintln(out)
		}
	}
	return nil
}

func cmdList() error {
	d, err := stateDirs()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(d.runs)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() { // skips the "latest" symlink
			continue
		}
		var meta runMeta
		data, err := os.ReadFile(filepath.Join(d.runs, entry.Name(), "meta.json"))
		if err != nil || json.Unmarshal(data, &meta) != nil {
			fmt.Printf("%s  (incomplete)\n", entry.Name())
			continue
		}
		fmt.Printf("%s  exit=%d  %s\n", entry.Name(), meta.ExitCode, clip(strings.Join(meta.Command, " "), 80))
	}
	return nil
}
