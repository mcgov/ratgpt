// Command ratgpt runs a command in a disposable VM and records its
// syscalls and HTTP(S) traffic.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const usage = `ratgpt: run a command in a disposable VM with syscall and HTTP(S) logging.

  ratgpt build [options]       build the VM's kernel and Arch Linux image
  ratgpt run [options] [--] [command [args...]]   (default command: claude)
  ratgpt report [run]          summary of a run (default: latest)
  ratgpt http [-full] [run]    HTTP exchanges of a run, optionally with bodies
  ratgpt view [run]            open a saved run in the live view
  ratgpt url                   live-view URLs of the runs in progress
  ratgpt list

Run "ratgpt <command> -h" for the options of a command.
`

//go:embed guest
var assets embed.FS

func main() {
	os.Exit(dispatch(os.Args[1:]))
}

func dispatch(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	var err error
	code := 0
	switch args[0] {
	case "build":
		code, err = cmdBuild(args[1:])
	case "run":
		code, err = cmdRun(args[1:])
	case "report":
		err = cmdReport(args[1:])
	case "http":
		err = cmdHTTP(args[1:])
	case "list":
		err = cmdList()
	case "view":
		err = cmdView(args[1:])
	case "url":
		err = cmdURL()
	case "relay": // internal: started by QEMU, see vmConfig.args
		err = cmdRelay(args[1:])
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "ratgpt: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ratgpt:", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

// dirs are the places ratgpt keeps state on the host.
type dirs struct {
	runs string // one subdirectory per run
	vm   string // base disk image and the ssh keys for it
}

func stateDirs() (dirs, error) {
	home := os.Getenv("RATGPT_HOME")
	if home == "" {
		state := os.Getenv("XDG_STATE_HOME")
		if state == "" {
			userHome, err := os.UserHomeDir()
			if err != nil {
				return dirs{}, err
			}
			state = filepath.Join(userHome, ".local", "state")
		}
		home = filepath.Join(state, "ratgpt")
	}
	return dirs{
		runs: filepath.Join(home, "runs"),
		vm:   filepath.Join(home, "vm"),
	}, nil
}

func mustAsset(name string) string {
	data, err := assets.ReadFile(name)
	if err != nil {
		panic(err) // embedded at build time
	}
	return string(data)
}

// run executes a host tool to completion and returns its stdout. On failure
// the error carries the tool's stderr.
func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		summary := strings.Join(args[:min(len(args), 3)], " ")
		return string(out), fmt.Errorf("%s %s: %w: %s", name, summary, err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

func podman(ctx context.Context, args ...string) (string, error) {
	return run(ctx, "podman", args...)
}
