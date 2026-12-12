package main

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// event is one completed syscall, or a process exit, from an strace log
// written with -f -ttt -T -yy.
type event struct {
	pid     int
	ts      float64
	exit    bool   // process exit; only pid and ts are set
	name    string // syscall name
	args    string // raw argument text
	ret     string // return value as printed
	retPath string // path strace attached to a returned fd
	errno   string // e.g. ENOENT; empty on success
}

func (e event) ok() bool { return e.errno == "" }

var (
	lineRE    = regexp.MustCompile(`^(\d+)\s+(\d+\.\d+)\s+(.*)$`)
	resumedRE = regexp.MustCompile(`^<\.\.\. \w+ resumed>(.*)$`)
	resultRE  = regexp.MustCompile(`^(-?\d+|\?|0x[0-9a-f]+)(?:<(.*?)>)?(?: (E[A-Z0-9]+))?(?: |$)`)
	stringRE  = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	argvRE    = regexp.MustCompile(`\[(.*)\]`)
	unixRE    = regexp.MustCompile(`sun_path=@?"([^"]*)"`)
	inetRE    = regexp.MustCompile(`sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"\)`)
	inet6RE   = regexp.MustCompile(`sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([^"]+)"`)
)

const unfinished = "<unfinished ...>"

// straceParser joins the "unfinished"/"resumed" halves strace prints when
// syscalls of different processes interleave.
type straceParser struct {
	pending map[int]string
}

func newStraceParser() *straceParser {
	return &straceParser{pending: make(map[int]string)}
}

// parseLine returns the event completed by line, if any.
func (p *straceParser) parseLine(line string) (event, bool) {
	m := lineRE.FindStringSubmatch(line)
	if m == nil {
		return event{}, false
	}
	pid, _ := strconv.Atoi(m[1])
	ts, _ := strconv.ParseFloat(m[2], 64)
	rest := m[3]
	if head, found := strings.CutSuffix(rest, unfinished); found {
		p.pending[pid] = strings.TrimRight(head, " ")
		return event{}, false
	}
	if r := resumedRE.FindStringSubmatch(rest); r != nil {
		rest = p.pending[pid] + r[1]
		delete(p.pending, pid)
	}
	if strings.HasPrefix(rest, "+++") {
		return event{pid: pid, ts: ts, exit: true}, true
	}
	if strings.HasPrefix(rest, "---") { // signal delivery
		return event{}, false
	}
	open := strings.Index(rest, "(")
	end := strings.LastIndex(rest, ") = ")
	if open < 0 || end < open {
		return event{}, false
	}
	result := resultRE.FindStringSubmatch(rest[end+4:])
	if result == nil {
		return event{}, false
	}
	return event{
		pid: pid, ts: ts, name: rest[:open], args: rest[open+1 : end],
		ret: result[1], retPath: result[2], errno: result[3],
	}, true
}

// parseStrace calls fn for every event in the log.
func parseStrace(r io.Reader, fn func(event)) error {
	parser := newStraceParser()
	reader := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := reader.ReadString('\n')
		if e, ok := parser.parseLine(strings.TrimRight(line, "\n")); ok {
			fn(e)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// unescape decodes the C-style escapes strace uses inside string arguments.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	simple := map[byte]byte{'n': '\n', 't': '\t', 'r': '\r', 'f': '\f', 'v': '\v', '"': '"', '\\': '\\'}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		if c, ok := simple[s[i]]; ok {
			out = append(out, c)
			continue
		}
		digits := 0
		value := 0
		for digits < 3 && i+digits < len(s) && s[i+digits] >= '0' && s[i+digits] <= '7' {
			value = value*8 + int(s[i+digits]-'0')
			digits++
		}
		if digits == 0 {
			out = append(out, '\\', s[i])
			continue
		}
		out = append(out, byte(value))
		i += digits - 1
	}
	return strings.ToValidUTF8(string(out), "�")
}

// quotedStrings returns every string literal in a syscall's argument text.
func quotedStrings(args string) []string {
	matches := stringRE.FindAllStringSubmatch(args, -1)
	out := make([]string, len(matches))
	for i, m := range matches {
		out[i] = unescape(m[1])
	}
	return out
}

// sockaddr extracts the address from a connect or bind argument list. family
// is "inet", "unix" or "" when the address is of another kind.
func sockaddr(args string) (family, addr string) {
	if strings.Contains(args, "AF_UNIX") {
		if m := unixRE.FindStringSubmatch(args); m != nil {
			return "unix", m[1]
		}
		return "unix", "?"
	}
	if m := inetRE.FindStringSubmatch(args); m != nil {
		return "inet", m[2] + ":" + m[1]
	}
	if m := inet6RE.FindStringSubmatch(args); m != nil {
		return "inet", "[" + m[2] + "]:" + m[1]
	}
	return "", ""
}

type execEvent struct {
	ts   float64
	pid  int
	exe  string
	argv []string
}

type connectStats struct {
	addr   string
	count  int
	errors map[string]int
}

// summary is what the report shows about a syscall log.
type summary struct {
	total       int
	byName      map[string]int
	execs       []execEvent
	failedExecs int
	connects    []*connectStats // in order of first use
	connectIdx  map[string]*connectStats
	listens     []string
	written     map[string]int
	deleted     []string
	renamed     [][2]string
	sensitive   map[string]int
	start       float64 // timestamp of the first event; 0 if the log is empty
}

func newSummary() *summary {
	return &summary{
		byName:     make(map[string]int),
		connectIdx: make(map[string]*connectStats),
		written:    make(map[string]int),
		sensitive:  make(map[string]int),
	}
}

var (
	sensitiveRE = regexp.MustCompile(`(/\.ssh/|/\.aws/|/\.gnupg/|/\.netrc|/\.npmrc|/\.git-credentials` +
		`|/\.config/gcloud|/\.kube/|/\.docker/config|\.env($|\.)|\.pem$` +
		`|id_rsa|id_ed25519|/etc/shadow|credentials)`)
	writeFlags = []string{"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}
	pseudoFS   = []string{"/proc/", "/dev/", "/sys/"}
)

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// activity is a syscall that the report and the live view care about.
type activity struct {
	kind      string // exec, exec-failed, connect, listen, open, delete, rename
	pid       int
	ts        float64
	exe       string
	argv      []string
	addr      string
	errno     string // failed connect
	path      string
	newPath   string // rename target
	write     bool   // open: for writing, outside /proc, /dev and /sys
	sensitive bool   // open: credential-like path
}

// classify picks out the syscalls worth showing; ok is false for the rest.
func classify(e event) (a activity, ok bool) {
	a = activity{pid: e.pid, ts: e.ts}
	if e.exit {
		return a, false
	}
	switch e.name {
	case "execve", "execveat":
		if !e.ok() {
			a.kind = "exec-failed"
			return a, true
		}
		a.kind, a.exe = "exec", "?"
		if all := quotedStrings(e.args); len(all) > 0 {
			a.exe = all[0]
		}
		if m := argvRE.FindStringSubmatch(e.args); m != nil {
			a.argv = quotedStrings(m[1])
		}
	case "connect":
		family, addr := sockaddr(e.args)
		if family != "inet" {
			return a, false
		}
		a.kind, a.addr = "connect", addr
		if !e.ok() && e.errno != "EINPROGRESS" {
			a.errno = e.errno
		}
	case "bind":
		family, addr := sockaddr(e.args)
		if !e.ok() || family != "inet" || strings.HasSuffix(addr, ":0") {
			return a, false
		}
		a.kind, a.addr = "listen", addr
	case "open", "openat", "creat":
		if !e.ok() {
			return a, false
		}
		a.kind, a.path = "open", e.retPath
		if a.path == "" {
			a.path = "?"
			if all := quotedStrings(e.args); len(all) > 0 {
				a.path = all[0]
			}
		}
		a.sensitive = sensitiveRE.MatchString(a.path) && !strings.HasPrefix(a.path, "/etc/ratgpt/")
		a.write = (e.name == "creat" || containsAny(e.args, writeFlags)) && !hasAnyPrefix(a.path, pseudoFS)
	case "unlink", "unlinkat", "rmdir":
		all := quotedStrings(e.args)
		if !e.ok() || len(all) == 0 {
			return a, false
		}
		a.kind, a.path = "delete", all[0]
	case "rename", "renameat", "renameat2":
		all := quotedStrings(e.args)
		if !e.ok() || len(all) < 2 {
			return a, false
		}
		a.kind, a.path, a.newPath = "rename", all[0], all[len(all)-1]
	default:
		return a, false
	}
	return a, true
}

func (s *summary) add(e event) {
	if s.start == 0 {
		s.start = e.ts
	}
	if e.exit {
		return
	}
	s.total++
	s.byName[e.name]++
	a, ok := classify(e)
	if !ok {
		return
	}
	switch a.kind {
	case "exec-failed":
		s.failedExecs++
	case "exec":
		s.execs = append(s.execs, execEvent{ts: a.ts, pid: a.pid, exe: a.exe, argv: a.argv})
	case "connect":
		stats := s.connectIdx[a.addr]
		if stats == nil {
			stats = &connectStats{addr: a.addr, errors: make(map[string]int)}
			s.connectIdx[a.addr] = stats
			s.connects = append(s.connects, stats)
		}
		stats.count++
		if a.errno != "" {
			stats.errors[a.errno]++
		}
	case "listen":
		s.listens = append(s.listens, a.addr)
	case "open":
		if a.sensitive {
			s.sensitive[a.path]++
		}
		if a.write {
			s.written[a.path]++
		}
	case "delete":
		s.deleted = append(s.deleted, a.path)
	case "rename":
		s.renamed = append(s.renamed, [2]string{a.path, a.newPath})
	}
}
