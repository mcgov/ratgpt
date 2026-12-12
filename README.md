# ratgpt

Run a command (an AI agent, usually) in a throwaway VM and record what it
does: every process it starts, the syscalls it makes with decoded arguments,
and the full request and response of every HTTP(S) call.

    go build -o ratgpt .       # or: go install
    ./ratgpt build             # once: kernel + Arch Linux image
    ./ratgpt run               # starts claude; or: ./ratgpt run -- <command>
    ./ratgpt report            # summary of the latest run
    ./ratgpt http -full        # every exchange with headers and bodies
    ./ratgpt view              # a saved run in the live view

Options come before the command or run id. Needs QEMU with KVM and ssh on
the host, plus podman for `ratgpt build` only; no root.

## Live view

Every run prints a `http://127.0.0.1:…/?t=…` URL (also: `ratgpt url`). The
page updates as the run goes:

- **Conversation**: each call to the model as a card with what was new in
  the request (your prompt, tool results) and the reply (thinking, text,
  tool calls), streamed replies reassembled. A card appears when its call
  completes.
- **Activity**: commands run, connections attempted, files written, deleted
  or renamed, credential-like files opened.
- **HTTP**: every exchange; click one for headers and bodies.
- **Syscalls**: the raw trace, newest lines, with a filter.
- **Pause VM** freezes the whole machine, agent included, until you resume.

The server listens on loopback only and every request needs the token in the
URL. The view is fed from an in-memory buffer of `-buffer` MiB (default 256);
beyond that the oldest entries are dropped from the view (not from the files).

`-ephemeral` keeps the logs only in that buffer: no log files, no report,
nothing left when the run ends. The live view is then the only way to look,
so the VM and the view stay up after the command exits until you press
Ctrl-C (`-hold` does the same for a normal run). The VM's disk layer still
lives on disk for the length of the run.

## What the agent gets

- A fresh VM per run: Arch Linux, 4 CPUs, 4 GB (`-cpus`, `-memory`), booted
  from a copy-on-write layer that is deleted afterwards. Claude Code is
  installed. The command runs as the user `agent` in `/home/agent/work`, with
  passwordless sudo unless you pass `-no-sudo`.
- Nothing from your home directory. The one thing copied in is the Claude
  Code credential, as an environment variable: `ANTHROPIC_API_KEY` or
  `CLAUDE_CODE_OAUTH_TOKEN` if set on the host, otherwise the access token
  from `~/.claude/.credentials.json`. The refresh token is never copied, so
  the VM's access ends when the token expires (hours) and it cannot disturb
  the host's login. `-no-credential` passes nothing.
- `-in DIR` copies a directory's contents into the work dir before the run.
  Afterwards the work dir is copied to `/tmp/ratgpt-<id>/` on the host
  (up to `-out-limit` MiB, default 2048; 0 to skip).
- `-e KEY=VALUE` or `-e KEY` adds environment variables.

## What it cannot do

- Reach the host or your network. The VM's network (QEMU user mode,
  `restrict=on`) has no route anywhere. The single exception is one address
  that leads to the logging proxy.
- Use the proxy to come back. The proxy refuses the host's own addresses and
  every private, loopback or link-local range, checked on the address it
  actually connects to.
- Use the ssh session. It goes host to VM only, with agent, X11 and port
  forwarding off and your ssh configuration ignored.

## Logs

Runs are kept in `~/.local/state/ratgpt/runs/<id>/` (`latest` points at the
newest):

| file | content |
|---|---|
| `report.md` | commands run, connections, HTTP table, files written/deleted, credential-like paths opened |
| `syscalls.log` | raw `strace -f` output with timestamps, durations and decoded fds |
| `http.jsonl` | one JSON object per exchange, bodies decoded; written as each exchange completes |
| `console.log` | the VM's serial console |

`-trace` picks the syscall set: `default` (process, network, file, credential
calls), `min`, `all`, or any `strace -e trace=` expression. `all` includes
every read and write and is much slower and larger.

## How it works

- **VM**: QEMU boots our own kernel directly (no bootloader, no initramfs, no
  modules) with the image as its disk. `ratgpt build` compiles the newest
  long-term kernel and assembles the Arch root filesystem, both inside Arch
  containers; `-install '...'` runs extra commands in the image, and
  `-rebuild-kernel` recompiles the kernel.
- **Syscalls**: a systemd service, `ratgpt-trace.service`, runs
  `strace -f` around a dedicated sshd (port 2222 in the VM). The command is
  started through that sshd, so it and everything it spawns is traced from
  the start. The trace is written to a virtio-serial port that QEMU appends
  to `syscalls.log` on the host as it happens.
- **If the tracer dies**: the session is in the service's control group, so
  systemd kills the command and all its children, then restarts the tracer
  (`Restart=always`). The run ends with exit code 255 and the report says
  the tracer died. strace blocks SIGTERM and friends; only SIGKILL or a
  crash gets this far.
- **Network**: ratgpt itself is the proxy. For each run it makes a
  certificate authority whose private key exists only in its memory, and
  installs the certificate in the VM after boot. HTTPS inside `CONNECT` is
  intercepted with it; the real server's certificate is verified against the
  host's roots before the VM is shown one of ours. Streams are passed on as
  they arrive. A `CONNECT` that is not TLS (ssh to a public host, say) is
  relayed untouched and logged as a tunnel, without its content.
- **Stopping**: SIGINT, SIGTERM or SIGHUP ends the session, then the logs are
  collected and the report written as usual (exit code 130).

## Layout

| path | content |
|---|---|
| `main.go`, `run.go` | CLI, a run from boot to report |
| `vm.go`, `build.go` | QEMU and ssh; kernel and image build |
| `mitm.go`, `relay.go` | intercepting proxy; per-connection relay QEMU starts |
| `live.go`, `llm.go`, `ui.html` | live view: event buffer and server, conversation decoding, the page |
| `qmp.go`, `view.go` | pausing the VM; replaying a saved run |
| `strace.go`, `report.go` | syscall log parser, report |
| `guest/` | kernel and rootfs build scripts, the tracing service, the session wrapper |

## Limits

- With sudo the agent is root in the VM. It cannot rewrite what was already
  logged, and killing the tracer kills its own session, but root can still
  start processes outside the traced session (through `systemd-run`, say)
  or change the service; those would be missing from the syscall log. With
  `-no-sudo` it can do neither. The HTTP log has no such gap either way,
  since the proxy is the only way out.
- With `-trace all`, reads and writes are logged with their data, which can
  include the credential.
- Auth headers and cookies are redacted in `http.jsonl` (`-no-redact` to keep
  them). Bodies and command lines are logged as they are, so secrets in those
  end up on disk.
- The proxy speaks HTTP/1.1 only, and asks servers for gzip or nothing so it
  can decode what it logs. WebSocket connections are relayed but their
  messages are not parsed.
- Clients that pin certificates refuse the proxy; the report lists them,
  without payloads. Programs that ignore the proxy settings, and anything
  over UDP (DNS included), have no way out.
- HTTP requests are not attributed to the process that made them.
- The copied-out work dir is whatever the agent left there; treat it as
  untrusted.
- The terminal session itself is not recorded.
