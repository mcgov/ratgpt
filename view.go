package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

// cmdView loads a saved run into the live view.
func cmdView(args []string) error {
	flags := flag.NewFlagSet("view", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	runDir, err := resolveRun(flags.Arg(0))
	if err != nil {
		return err
	}
	h := newHub(1 << 40) // a replay is as big as the files are
	sources := []struct {
		file string
		read func(io.Reader, io.Writer) error
	}{
		{"syscalls.log", h.ingestTrace},
		{"http.jsonl", h.ingestHTTP},
	}
	for _, source := range sources {
		f, err := os.Open(filepath.Join(runDir, source.file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		err = source.read(f, nil)
		f.Close()
		if err != nil {
			return err
		}
	}
	id := filepath.Base(runDir)
	server := &liveServer{hub: h, status: func() liveStatus {
		return liveStatus{ID: id, State: "replay"}
	}}
	url, stop, err := server.start()
	if err != nil {
		return err
	}
	defer stop()
	fmt.Fprintf(os.Stderr, "ratgpt: %s\nratgpt: Ctrl-C to stop\n", url)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	<-ctx.Done()
	return nil
}

// cmdURL prints the live-view URLs of the runs in progress.
func cmdURL() error {
	runtime, err := runtimeDir()
	if err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(runtime, "*.url"))
	for _, file := range files {
		url, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		fmt.Printf("%s  %s\n", strings.TrimSuffix(filepath.Base(file), ".url"), strings.TrimSpace(string(url)))
	}
	return nil
}
