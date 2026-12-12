package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

const builderImage = "docker.io/library/archlinux:latest"

type buildOptions struct {
	install       string
	disk          string
	rebuildKernel bool
}

func cmdBuild(args []string) (int, error) {
	var opts buildOptions
	flags := flag.NewFlagSet("build", flag.ContinueOnError)
	flags.StringVar(&opts.install, "install", "", "extra shell commands run as root while building the image, e.g. pacman -S --noconfirm nodejs")
	flags.StringVar(&opts.disk, "disk", "20G", "size of the VM disk")
	flags.BoolVar(&opts.rebuildKernel, "rebuild-kernel", false, "compile the kernel again even if one is cached")
	if err := flags.Parse(args); err != nil {
		return 2, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := buildBase(ctx, opts); err != nil {
		return 1, err
	}
	return 0, nil
}

// buildBase produces the kernel and the root filesystem image. Both are
// built in Arch containers, so nothing is installed on the host and no VM
// has to boot.
func buildBase(ctx context.Context, opts buildOptions) error {
	d, err := stateDirs()
	if err != nil {
		return err
	}
	files := d.vmFiles()
	if err := os.MkdirAll(d.vm, 0o700); err != nil {
		return err
	}
	for _, key := range []string{files.sshKey, files.hostKey} {
		if _, err := os.Stat(key); err == nil {
			continue
		}
		if _, err := run(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ratgpt", "-f", key); err != nil {
			return err
		}
	}

	// Everything the build containers read, gathered in one directory.
	inputs, err := os.MkdirTemp("", "ratgpt-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(inputs)
	copies := map[string]string{
		"ssh_key.pub":  files.sshKey + ".pub",
		"host_key":     files.hostKey,
		"host_key.pub": files.hostKey + ".pub",
	}
	for name, source := range copies {
		data, err := os.ReadFile(source)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(inputs, name), data, 0o600); err != nil {
			return err
		}
	}
	generated := map[string]string{
		"ratgpt-run":           mustAsset("guest/ratgpt-run"),
		"ratgpt-trace":         mustAsset("guest/ratgpt-trace"),
		"ratgpt-trace.service": mustAsset("guest/ratgpt-trace.service"),
		"kernel.sh":            mustAsset("guest/kernel.sh"),
		"rootfs.sh":            mustAsset("guest/rootfs.sh"),
		"extra-install":        opts.install,
	}
	for name, content := range generated {
		if err := os.WriteFile(filepath.Join(inputs, name), []byte(content), 0o600); err != nil {
			return err
		}
	}

	logPath := filepath.Join(d.vm, "build.log")
	log, err := os.Create(logPath)
	if err != nil {
		return err
	}
	defer log.Close()
	builder := func(script string, extra ...string) error {
		args := []string{"run", "--rm", "--pull=newer", "--no-hosts", "--no-hostname",
			"-v", inputs + ":/in:ro", "-v", d.vm + ":/out"}
		args = append(args, extra...)
		args = append(args, builderImage, "bash", "/in/"+script)
		cmd := exec.CommandContext(ctx, "podman", args...)
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%s failed: %w; last output:\n%s\n(full log: %s)", script, err, tail(logPath, 25), logPath)
		}
		return nil
	}

	if _, err := os.Stat(files.kernel); err != nil || opts.rebuildKernel {
		fmt.Fprintf(os.Stderr, "ratgpt: compiling the kernel (several minutes, once); log: %s\n", logPath)
		if err := builder("kernel.sh"); err != nil {
			return err
		}
	}

	fmt.Fprintf(os.Stderr, "ratgpt: building the Arch root filesystem; log: %s\n", logPath)
	raw := filepath.Join(d.vm, "rootfs.raw")
	defer os.Remove(raw)
	if err := builder("rootfs.sh", "-e", "RATGPT_DISK="+opts.disk); err != nil {
		return err
	}
	staging := files.base + ".building"
	defer os.Remove(staging)
	if _, err := run(ctx, "qemu-img", "convert", "-c", "-O", "qcow2", raw, staging); err != nil {
		return err
	}

	hostPub, err := os.ReadFile(files.hostKey + ".pub")
	if err != nil {
		return err
	}
	if err := os.WriteFile(files.knownHosts, []byte(hostKeyAlias+" "+string(hostPub)), 0o600); err != nil {
		return err
	}
	if err := os.Rename(staging, files.base); err != nil {
		return err
	}
	version, _ := os.ReadFile(filepath.Join(d.vm, "kernel.version"))
	fmt.Fprintf(os.Stderr, "ratgpt: ready: %s (kernel %s)\n", files.base, strings.TrimSpace(string(version)))
	return nil
}

// tail returns the last n lines of a file.
func tail(path string, n int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// cmdRelay connects its stdin and stdout to a TCP address. QEMU starts one
// per connection the VM opens to the proxy address.
func cmdRelay(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ratgpt relay SOCKET")
	}
	return relay(args[0])
}
