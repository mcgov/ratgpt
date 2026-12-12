package main

import (
	"io"
	"net"
	"os"
)

// relay copies stdin to the unix socket at path and the socket to stdout
// until both sides are done.
func relay(path string) error {
	conn, err := net.Dial("unix", path)
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() {
		io.Copy(conn, os.Stdin)
		conn.(*net.UnixConn).CloseWrite()
	}()
	_, err = io.Copy(os.Stdout, conn)
	return err
}
