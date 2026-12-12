package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// Address inside the VM's network that QEMU forwards to the proxy.
	guestProxyAddr = "10.0.2.100:8080"
	hostKeyAlias   = "ratgpt-vm"
	// Port of the sshd that runs under strace; agent sessions use it. The
	// regular sshd on 22 is for the host's own housekeeping and is not traced.
	guestTracedPort = 2222
	traceUnit       = "ratgpt-trace.service"
)

// vmFiles are the long-lived files of the base VM.
type vmFiles struct {
	base       string // root filesystem image; runs boot throwaway overlays of it
	kernel     string // booted directly by QEMU; the image has no bootloader
	sshKey     string // private key authorised for root in the VM
	hostKey    string // the VM's own sshd key, generated here so it can be pinned
	knownHosts string
}

func (d dirs) vmFiles() vmFiles {
	return vmFiles{
		base:       filepath.Join(d.vm, "base.qcow2"),
		kernel:     filepath.Join(d.vm, "vmlinuz"),
		sshKey:     filepath.Join(d.vm, "ssh_key"),
		hostKey:    filepath.Join(d.vm, "host_key"),
		knownHosts: filepath.Join(d.vm, "known_hosts"),
	}
}

type vmConfig struct {
	kernel     string
	disk       string
	memory     string // QEMU -m value, e.g. 4G
	cpus       int
	sshPort    int    // host loopback port forwarded to the VM's management sshd
	tracedPort int    // host loopback port forwarded to the traced sshd
	proxySock  string // unix socket of the proxy
	consoleLog string // serial console output
	traceLog   string // file or FIFO receiving the virtio-serial trace port
	qmpSocket  string // QEMU monitor socket, for pausing
	stderrLog  string
}

// The kernel configures the network itself (no DHCP client in the VM).
const kernelCmdline = "root=/dev/vda rw console=ttyS0 net.ifnames=0 " +
	"ip=10.0.2.15::10.0.2.2:255.255.255.0:ratgpt:eth0:off"

func (c vmConfig) args() ([]string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	for _, path := range []string{self, c.proxySock} {
		if strings.ContainsAny(path, " ,") {
			return nil, fmt.Errorf("ratgpt cannot work with a path containing spaces or commas: %s", path)
		}
	}
	// With restrict=on the VM can reach nothing on the host or beyond it.
	// The only openings are sshd (host to VM) and the proxy address, for
	// which QEMU starts one "ratgpt relay" per connection.
	netdev := fmt.Sprintf("user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:%d-:22,"+
		"hostfwd=tcp:127.0.0.1:%d-:%d,guestfwd=tcp:%s-cmd:%s relay %s",
		c.sshPort, c.tracedPort, guestTracedPort, guestProxyAddr, self, c.proxySock)
	args := []string{
		"-kernel", c.kernel, "-append", kernelCmdline,
		"-enable-kvm", "-cpu", "host", "-machine", "q35",
		"-m", c.memory, "-smp", strconv.Itoa(c.cpus),
		"-display", "none", "-serial", "file:" + c.consoleLog,
		"-drive", "file=" + c.disk + ",if=virtio,format=qcow2,discard=unmap",
		"-netdev", netdev,
		"-device", "virtio-net-pci,netdev=n0,mac=52:54:00:a9:e5:01",
		"-device", "virtio-rng-pci",
	}
	args = append(args,
		"-device", "virtio-serial-pci",
		"-chardev", "file,id=trace,path="+c.traceLog,
		"-device", "virtserialport,chardev=trace,name=ratgpt.trace",
		"-qmp", "unix:"+c.qmpSocket+",server=on,wait=off")
	return args, nil
}

// vm is a running QEMU process.
type vm struct {
	cancel context.CancelFunc
	done   chan struct{} // closed when QEMU has exited
	err    error         // QEMU's exit status; valid once done is closed
}

// startVM boots a VM. It keeps running until stop is called or the guest
// powers itself off.
func startVM(c vmConfig) (*vm, error) {
	args, err := c.args()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	// Own process group: a Ctrl-C at the terminal must not kill the VM
	// before the logs are collected.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	stderr, err := os.Create(c.stderrLog)
	if err != nil {
		cancel()
		return nil, err
	}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		cancel()
		stderr.Close()
		return nil, fmt.Errorf("starting qemu: %w", err)
	}
	v := &vm{cancel: cancel, done: make(chan struct{})}
	go func() {
		v.err = cmd.Wait()
		stderr.Close()
		close(v.done)
	}()
	return v, nil
}

func (v *vm) stop() {
	v.cancel()
	<-v.done
}

// sshTarget is how the host reaches a VM's sshd. The connection only ever
// goes host to VM: forwarding of agents, X11 and ports is off, and the user's
// own ssh configuration is not read.
type sshTarget struct {
	port  int
	files vmFiles
}

func (t sshTarget) command(ctx context.Context, tty bool, remote string) *exec.Cmd {
	args := []string{
		"-F", "/dev/null",
		"-i", t.files.sshKey, "-p", strconv.Itoa(t.port),
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + t.files.knownHosts,
		"-o", "StrictHostKeyChecking=yes",
		"-o", "HostKeyAlias=" + hostKeyAlias,
		"-o", "ForwardAgent=no", "-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
		"-o", "ControlPath=none", "-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
	}
	if tty {
		args = append(args, "-tt")
	} else {
		args = append(args, "-T")
	}
	args = append(args, "root@127.0.0.1", remote)
	return exec.CommandContext(ctx, "ssh", args...)
}

// output runs a command in the VM, optionally feeding it stdin.
func (t sshTarget) output(ctx context.Context, stdin string, remote string) (string, error) {
	cmd := t.command(ctx, false, remote)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("in VM: %s: %w: %s", remote, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// waitSSH blocks until the VM accepts ssh logins.
func (t sshTarget) waitSSH(ctx context.Context, v *vm, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		if _, err := t.output(ctx, "", "true"); err == nil {
			return nil
		}
		select {
		case <-v.done:
			return fmt.Errorf("VM exited during boot: %v", v.err)
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return fmt.Errorf("VM did not accept ssh within %s", timeout)
			}
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// freePort asks the kernel for an unused loopback TCP port.
func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// shellQuote quotes s as one word for the VM's shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellJoin(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	return strings.Join(quoted, " ")
}
