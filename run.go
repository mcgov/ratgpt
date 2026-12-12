package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// tracePresets name useful strace -e trace= expressions.
var tracePresets = map[string]string{
	// exec, network and anything that names a file; skips read/write/futex noise
	"default": "%process,%network,%file,%creds,ptrace,bpf,mount,umount2",
	"min":     "execve,execveat,connect,bind,listen,accept,accept4",
	"all":     "all",
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

type runOptions struct {
	trace        string
	strsize      int
	env          stringList
	copyIn       string
	outLimit     int64 // bytes of the VM work dir copied back; 0 disables the copy
	memory       string
	cpus         int
	noRedact     bool
	noCredential bool
	noSudo       bool
	ephemeral    bool
	hold         bool
	buffer       int64 // bytes of logs kept in memory for the live view
	command      []string
}

// runMeta is stored as meta.json in the run directory.
type runMeta struct {
	ID         string    `json:"id"`
	Command    []string  `json:"command"`
	Trace      string    `json:"trace"`
	Proxy      string    `json:"proxy"`
	OutDir     string    `json:"out_dir,omitempty"`
	Credential string    `json:"credential,omitempty"` // name of the variable passed in, never its value
	Started    time.Time `json:"started"`
	Ended      time.Time `json:"ended"`
	ExitCode   int       `json:"exit_code"`
	Sudo       bool      `json:"sudo"`
	// The tracer service died during the run (systemd then killed the
	// session and restarted the tracer).
	TracerDied bool `json:"tracer_died"`
}

func cmdRun(args []string) (int, error) {
	var opts runOptions
	var outLimitMiB int64
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.StringVar(&opts.trace, "trace", "default", "syscall set: default, min, all, or a strace -e trace= expression")
	flags.IntVar(&opts.strsize, "strsize", 1024, "max bytes of each string argument logged")
	flags.Var(&opts.env, "e", "KEY=VALUE, or KEY to copy from the host environment (repeatable)")
	flags.StringVar(&opts.copyIn, "in", "", "host directory whose contents are copied into the VM work dir")
	flags.Int64Var(&outLimitMiB, "out-limit", 2048, "MiB of the VM work dir copied back to /tmp afterwards; 0 to skip")
	flags.StringVar(&opts.memory, "memory", "4G", "VM memory")
	flags.IntVar(&opts.cpus, "cpus", 4, "VM CPUs")
	flags.BoolVar(&opts.noRedact, "no-redact", false, "log auth headers and cookies in full")
	var bufferMiB int64
	flags.BoolVar(&opts.ephemeral, "ephemeral", false, "keep logs only in memory: nothing is written to disk and nothing remains afterwards")
	flags.Int64Var(&bufferMiB, "buffer", 256, "MiB of logs held in memory for the live view; the oldest are dropped beyond that")
	flags.BoolVar(&opts.hold, "hold", false, "keep the VM and the live view up after the command exits, until Ctrl-C (default with -ephemeral)")
	flags.BoolVar(&opts.noSudo, "no-sudo", false, "take root away from the agent, so it cannot interfere with tracing")
	flags.BoolVar(&opts.noCredential, "no-credential", false, "do not pass the Claude Code credential into the VM")
	if err := flags.Parse(args); err != nil {
		return 2, err
	}
	opts.outLimit = outLimitMiB << 20
	opts.buffer = max(bufferMiB, 1) << 20
	if opts.ephemeral && !flagSet(flags, "hold") {
		opts.hold = true
	}
	opts.command = flags.Args()
	if len(opts.command) == 0 {
		opts.command = []string{"claude"}
	}
	return runInstrumented(opts)
}

// session is one instrumented run: a proxy container, a throwaway VM and the
// live view of both.
type session struct {
	opts   runOptions
	dirs   dirs
	runDir string // logs; on tmpfs and removed afterwards for an ephemeral run
	disk   string
	qmp    string // QEMU monitor socket
	vm     *vm
	ssh    sshTarget
	booted bool
	meta   runMeta

	hub       *hub
	mitm      *mitmProxy
	proxySock string
	httpMu    sync.Mutex
	httpLog   *os.File   // nil for an ephemeral run
	inputs    []*os.File // FIFO the VM writes its trace to
	tees      []*os.File // log files on disk; none for an ephemeral run
	ingest    sync.WaitGroup
	stateMu   sync.Mutex
	state     string // starting, running, paused, exited
	exitCode  *int
}

func (s *session) setState(state string) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.state = state
}

func (s *session) status() liveStatus {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return liveStatus{ID: s.meta.ID, Command: strings.Join(s.meta.Command, " "), State: s.state, ExitCode: s.exitCode}
}

// pause freezes or resumes the whole VM.
func (s *session) pause(ctx context.Context, paused bool) error {
	s.stateMu.Lock()
	state := s.state
	s.stateMu.Unlock()
	if state != "running" && state != "paused" {
		return errors.New("the VM is not running")
	}
	command, next := "cont", "running"
	if paused {
		command, next = "stop", "paused"
	}
	if err := qmpCommand(ctx, s.qmp, command); err != nil {
		return err
	}
	s.setState(next)
	return nil
}

// runtimeDir is a private tmpfs directory for things that must not outlive
// the session.
func runtimeDir() (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		base = filepath.Join(os.TempDir(), fmt.Sprintf("ratgpt-runtime-%d", os.Getuid()))
	}
	dir := filepath.Join(base, "ratgpt")
	return dir, os.MkdirAll(dir, 0o700)
}

// recordHTTP receives each record from the proxy.
func (s *session) recordHTTP(record httpRecord) {
	line, err := json.Marshal(record)
	if err != nil {
		return
	}
	line = append(line, '\n')
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	if s.httpLog != nil {
		s.httpLog.Write(line)
	}
	s.hub.publishHTTP(line)
}

// openLogs creates the FIFO the VM writes its trace to and starts reading
// it into the hub, and opens the log files unless the run is ephemeral.
func (s *session) openLogs() error {
	if !s.opts.ephemeral {
		var err error
		s.httpLog, err = os.OpenFile(filepath.Join(s.runDir, "http.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		s.tees = append(s.tees, s.httpLog)
	}
	sources := []struct {
		fifo, file string
		read       func(io.Reader, io.Writer) error
	}{
		{"trace.fifo", "syscalls.log", s.hub.ingestTrace},
	}
	for _, source := range sources {
		path := filepath.Join(s.runDir, source.fifo)
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			return err
		}
		// Read-write, so opening does not wait for the writer and reads do
		// not end when a writer goes away.
		in, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		s.inputs = append(s.inputs, in)
		var tee io.Writer
		if !s.opts.ephemeral {
			file, err := os.OpenFile(filepath.Join(s.runDir, source.file), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			s.tees = append(s.tees, file)
			tee = file
		}
		s.ingest.Add(1)
		go func() {
			defer s.ingest.Done()
			if err := source.read(in, tee); err != nil {
				fmt.Fprintf(os.Stderr, "ratgpt: reading %s: %v\n", source.fifo, err)
			}
		}()
	}
	return nil
}

// closeLogs is called once the writers are gone: it reads what is still in
// the FIFOs, then closes everything.
func (s *session) closeLogs() {
	for _, in := range s.inputs {
		if err := in.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			in.Close()
		}
	}
	s.ingest.Wait()
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	for _, f := range append(s.inputs, s.tees...) {
		f.Close()
	}
	s.httpLog = nil
}

func runInstrumented(opts runOptions) (int, error) {
	d, err := stateDirs()
	if err != nil {
		return 1, err
	}
	files := d.vmFiles()
	for _, file := range []string{files.base, files.kernel} {
		if _, err := os.Stat(file); err != nil {
			return 1, errors.New("no VM image; run `ratgpt build` first")
		}
	}
	trace := opts.trace
	if preset, ok := tracePresets[trace]; ok {
		trace = preset
	}
	guestEnv, traceEnv, credential, err := guestEnvironment(opts, trace)
	if err != nil {
		return 1, err
	}
	runtime, err := runtimeDir()
	if err != nil {
		return 1, err
	}

	// Any termination signal cancels ctx. Cancelling ends the session but
	// the logs are still collected afterwards.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	suffix := make([]byte, 2)
	if _, err := rand.Read(suffix); err != nil {
		return 1, err
	}
	id := time.Now().Format("20060102-150405-") + hex.EncodeToString(suffix)
	s := &session{
		opts:   opts,
		dirs:   d,
		runDir: filepath.Join(d.runs, id),
		disk:   filepath.Join(d.vm, "run-"+id+".qcow2"),
		ssh:    sshTarget{files: files},
		hub:    newHub(opts.buffer),
		state:  "starting",
		meta: runMeta{
			ID: id, Command: opts.command, Trace: trace, Proxy: guestProxyAddr,
			Credential: credential, Started: time.Now(), Sudo: !opts.noSudo,
		},
	}
	if opts.ephemeral {
		s.runDir = filepath.Join(runtime, id)
		defer os.RemoveAll(s.runDir)
	}
	s.qmp = filepath.Join(s.runDir, "qmp.sock")
	if err := os.MkdirAll(s.runDir, 0o700); err != nil {
		return 1, err
	}
	if err := s.openLogs(); err != nil {
		return 1, err
	}
	if s.mitm, err = newMITMProxy(!opts.noRedact, s.recordHTTP); err != nil {
		return 1, err
	}
	s.proxySock = filepath.Join(s.runDir, "proxy.sock")
	proxyListener, err := net.Listen("unix", s.proxySock)
	if err != nil {
		return 1, err
	}
	defer proxyListener.Close()
	go s.mitm.serve(proxyListener)
	server := &liveServer{hub: s.hub, status: s.status, pause: s.pause}
	url, stopServer, err := server.start()
	if err != nil {
		return 1, err
	}
	defer stopServer()
	urlFile := filepath.Join(runtime, id+".url")
	if err := os.WriteFile(urlFile, []byte(url+"\n"), 0o600); err != nil {
		return 1, err
	}
	defer os.Remove(urlFile)
	fmt.Fprintf(os.Stderr, "ratgpt: run %s\nratgpt: live view: %s\n", id, url)

	code, runErr := s.execute(ctx, guestEnv, traceEnv)
	s.meta.Ended = time.Now()
	s.meta.ExitCode = code
	s.stateMu.Lock()
	s.state, s.exitCode = "exited", &code
	s.stateMu.Unlock()
	if opts.hold && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "ratgpt: exit %d; the live view stays up until you press Ctrl-C\n", code)
		<-ctx.Done()
	}
	collectErr := s.collect()
	if s.meta.TracerDied {
		fmt.Fprintln(os.Stderr, "ratgpt: the tracer died during the run; the session was killed with it")
	}
	if opts.ephemeral {
		fmt.Fprintf(os.Stderr, "ratgpt: exit %d; ephemeral run, no logs kept\n", code)
	} else {
		fmt.Fprintf(os.Stderr, "ratgpt: exit %d; report: %s\n", code, filepath.Join(s.runDir, "report.md"))
	}
	if s.meta.OutDir != "" {
		fmt.Fprintf(os.Stderr, "ratgpt: VM work dir copied to %s\n", s.meta.OutDir)
	}
	return code, errors.Join(runErr, collectErr)
}

// execute boots the VM behind the proxy, runs the command over ssh in the
// foreground and returns its exit code.
func (s *session) execute(ctx context.Context, guestEnv, traceEnv string) (int, error) {
	var err error
	// The VM writes to a copy-on-write layer over the base image, deleted
	// after the run.
	if _, err := run(ctx, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
		"-b", s.ssh.files.base, s.disk); err != nil {
		return 1, err
	}
	if s.ssh.port, err = freePort(); err != nil {
		return 1, err
	}
	traced := s.ssh
	if traced.port, err = freePort(); err != nil {
		return 1, err
	}
	s.vm, err = startVM(vmConfig{
		kernel: s.ssh.files.kernel, disk: s.disk, memory: s.opts.memory, cpus: s.opts.cpus,
		sshPort: s.ssh.port, tracedPort: traced.port, proxySock: s.proxySock,
		consoleLog: filepath.Join(s.runDir, "console.log"),
		traceLog:   filepath.Join(s.runDir, "trace.fifo"),
		stderrLog:  filepath.Join(s.runDir, "qemu.log"),
		qmpSocket:  s.qmp,
	})
	if err != nil {
		return 1, err
	}
	if err := s.ssh.waitSSH(ctx, s.vm, 3*time.Minute); err != nil {
		return 1, err
	}
	s.booted = true

	// Root-only in the VM; the wrapper exports it to the agent's environment.
	if _, err := s.ssh.output(ctx, guestEnv,
		"umask 077 && mkdir -p /run/ratgpt && cat > /run/ratgpt/env"); err != nil {
		return 1, err
	}
	// Trust this run's CA.
	if _, err := s.ssh.output(ctx, string(s.mitm.caPEM),
		"cat > /etc/ca-certificates/trust-source/anchors/ratgpt.crt && "+
			"cp /etc/ca-certificates/trust-source/anchors/ratgpt.crt /usr/local/share/ca-certificates/ratgpt.crt && "+
			"update-ca-trust"); err != nil {
		return 1, fmt.Errorf("installing the CA in the VM: %w", err)
	}
	if s.opts.noSudo {
		if _, err := s.ssh.output(ctx, "", "rm /etc/sudoers.d/agent"); err != nil {
			return 1, err
		}
	}
	// Start the tracer with this run's settings and wait for its sshd.
	if _, err := s.ssh.output(ctx, traceEnv, "cat > /run/ratgpt/trace.env && systemctl start "+traceUnit+
		" && for i in $(seq 100); do (echo > /dev/tcp/127.0.0.1/"+strconv.Itoa(guestTracedPort)+
		") 2>/dev/null && exit 0; sleep 0.1; done; exit 1"); err != nil {
		return 1, fmt.Errorf("starting the tracer: %w", err)
	}
	if s.opts.copyIn != "" {
		if err := s.copyIn(ctx); err != nil {
			return 1, fmt.Errorf("copying %s into the VM: %w", s.opts.copyIn, err)
		}
	}

	s.setState("running")
	tty := isTerminal(os.Stdin) && isTerminal(os.Stdout)
	cmd := traced.command(ctx, tty, "ratgpt-run "+shellJoin(s.opts.command))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return 130, nil
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit):
		return exit.ExitCode(), nil
	default:
		return 1, err
	}
}

func (s *session) copyIn(ctx context.Context) error {
	pack := exec.CommandContext(ctx, "tar", "-c", "-C", s.opts.copyIn, ".")
	unpack := s.ssh.command(ctx, false,
		"tar -x --no-same-owner -C /home/agent/work && chown -R agent:agent /home/agent/work")
	return pipe(pack, unpack, -1)
}

// copyOut copies the VM's work dir to a new directory under /tmp. The VM
// decides what is in that stream, so it is size-limited and unpacked without
// its ownership or special permission bits.
func (s *session) copyOut(ctx context.Context) error {
	outDir := "/tmp/ratgpt-" + s.meta.ID
	if err := os.Mkdir(outDir, 0o700); err != nil {
		return err
	}
	s.meta.OutDir = outDir
	pack := s.ssh.command(ctx, false, "tar -c -C /home/agent/work .")
	unpack := exec.CommandContext(ctx, "tar", "-x", "--no-same-owner", "--no-same-permissions", "-C", outDir)
	err := pipe(pack, unpack, s.opts.outLimit)
	// tar applied the mode the VM gave its work dir; keep ours private.
	return errors.Join(err, os.Chmod(outDir, 0o700))
}

// pipe runs `from | to`, passing at most limit bytes (no limit if negative).
func pipe(from, to *exec.Cmd, limit int64) error {
	stream, err := from.StdoutPipe()
	if err != nil {
		return err
	}
	var fromErr, toErr strings.Builder
	from.Stderr, to.Stderr = &fromErr, &toErr
	limited := &io.LimitedReader{R: stream, N: limit}
	to.Stdin = stream
	if limit >= 0 {
		to.Stdin = limited
	}
	if err := from.Start(); err != nil {
		return err
	}
	if err := to.Start(); err != nil {
		from.Process.Kill()
		from.Wait()
		return err
	}
	err = to.Wait()
	if limit >= 0 && limited.N == 0 {
		from.Process.Kill()
		from.Wait()
		return fmt.Errorf("more than %d MiB; the copy is incomplete", limit>>20)
	}
	if waitErr := from.Wait(); waitErr != nil {
		return fmt.Errorf("%w: %s", waitErr, strings.TrimSpace(fromErr.String()))
	}
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(toErr.String()))
	}
	return nil
}

// collect copies the work dir out, destroys the VM and the proxy and, unless
// the run is ephemeral, writes the report. It runs even after a cancelled or
// failed run, so it has its own context and keeps going past individual
// failures.
func (s *session) collect() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var errs []error

	if s.booted {
		if s.status().State == "paused" {
			_ = qmpCommand(ctx, s.qmp, "cont")
		}
		// Healthy means still active and never restarted. Right after a
		// death the unit is waiting to restart, so check both.
		state, err := s.ssh.output(ctx, "", "systemctl show -p ActiveState -p NRestarts --value "+traceUnit)
		fields := strings.Fields(state)
		healthy := err == nil && len(fields) == 2 &&
			((fields[0] == "active" && fields[1] == "0") || (fields[0] == "0" && fields[1] == "active"))
		s.meta.TracerDied = !healthy
	}
	if s.booted && s.opts.outLimit > 0 {
		if err := s.copyOut(ctx); err != nil {
			errs = append(errs, fmt.Errorf("copying the work dir out: %w", err))
		}
	}
	if s.vm != nil {
		s.vm.stop()
	}
	if err := os.Remove(s.disk); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	s.closeLogs()
	if s.opts.ephemeral {
		return errors.Join(errs...)
	}

	for _, name := range []string{"trace.fifo", "proxy.sock", "qmp.sock"} {
		os.Remove(filepath.Join(s.runDir, name))
	}
	meta, err := json.MarshalIndent(s.meta, "", "  ")
	errs = append(errs, err, os.WriteFile(filepath.Join(s.runDir, "meta.json"), meta, 0o600))

	latest := filepath.Join(s.dirs.runs, "latest")
	if err := os.Remove(latest); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	errs = append(errs, os.Symlink(s.meta.ID, latest))

	report, err := buildReport(s.runDir)
	errs = append(errs, err)
	if err == nil {
		errs = append(errs, os.WriteFile(filepath.Join(s.runDir, "report.md"), []byte(report), 0o600))
	}
	return errors.Join(errs...)
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// guestEnvironment builds two files for the VM: the shell-sourceable
// environment of the agent's command, and the tracer's settings as a systemd
// EnvironmentFile. It also returns the name of the credential variable the
// first one carries, if any.
func guestEnvironment(opts runOptions, trace string) (file, traceFile, credential string, err error) {
	traceFile = fmt.Sprintf("RATGPT_TRACE=%s\nRATGPT_STRSIZE=%d\n", trace, opts.strsize)
	if strings.ContainsAny(trace, " \t\n\"'\\") {
		return "", "", "", fmt.Errorf("invalid -trace expression %q", trace)
	}
	var vars [][2]string
	if !opts.noCredential {
		name, value, err := claudeCredential()
		if err != nil {
			return "", "", "", err
		}
		if name != "" {
			vars = append(vars, [2]string{name, value})
			credential = name
		} else {
			fmt.Fprintln(os.Stderr, "ratgpt: no Claude Code credential found on the host; the VM gets none")
		}
	}
	for _, item := range opts.env {
		name, value, hasValue := strings.Cut(item, "=")
		if !hasValue {
			value = os.Getenv(name)
		}
		vars = append(vars, [2]string{name, value})
	}
	var b strings.Builder
	for _, v := range vars {
		if !envNameRE.MatchString(v[0]) {
			return "", "", "", fmt.Errorf("invalid environment variable name %q", v[0])
		}
		b.WriteString(v[0] + "=" + shellQuote(v[1]) + "\n")
	}
	return b.String(), traceFile, credential, nil
}

// claudeCredential finds the one secret Claude Code needs to call the API,
// as an environment variable for the VM. From a stored login only the
// short-lived access token is taken: the refresh token stays on the host, so
// the VM can neither extend its access nor invalidate the host's login.
func claudeCredential() (name, value string, err error) {
	for _, name := range []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"} {
		if value := os.Getenv(name); value != "" {
			return name, value, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	data, err := os.ReadFile(filepath.Join(home, ".claude", ".credentials.json"))
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	var stored struct {
		OAuth struct {
			AccessToken string `json:"accessToken"`
			ExpiresAt   int64  `json:"expiresAt"` // Unix milliseconds
		} `json:"claudeAiOauth"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return "", "", fmt.Errorf("reading Claude Code credentials: %w", err)
	}
	if stored.OAuth.AccessToken == "" {
		return "", "", nil
	}
	left := time.Until(time.UnixMilli(stored.OAuth.ExpiresAt))
	switch {
	case left <= 0:
		return "", "", errors.New("the Claude Code access token on this machine has expired; " +
			"run `claude` here once to refresh it, or pass -no-credential")
	case left < 30*time.Minute:
		fmt.Fprintf(os.Stderr, "ratgpt: the Claude Code access token expires in %s; "+
			"run `claude` on the host to refresh it for longer sessions\n", left.Round(time.Minute))
	}
	return "CLAUDE_CODE_OAUTH_TOKEN", stored.OAuth.AccessToken, nil
}

func flagSet(flags *flag.FlagSet, name string) bool {
	set := false
	flags.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func isTerminal(f *os.File) bool {
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}
