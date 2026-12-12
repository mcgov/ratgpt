package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// qmpCommand sends one command to QEMU's monitor socket, e.g. "stop" to
// freeze the VM and "cont" to let it run again.
func qmpCommand(ctx context.Context, socket, command string) error {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	decoder := json.NewDecoder(conn)
	// Replies are objects with "return" or "error"; the greeting and
	// asynchronous events have neither and are skipped.
	exchange := func(execute string) error {
		if execute != "" {
			if err := json.NewEncoder(conn).Encode(map[string]string{"execute": execute}); err != nil {
				return err
			}
		}
		for {
			var reply struct {
				Greeting json.RawMessage `json:"QMP"`
				Return   json.RawMessage `json:"return"`
				Error    *struct {
					Desc string `json:"desc"`
				} `json:"error"`
			}
			if err := decoder.Decode(&reply); err != nil {
				return err
			}
			switch {
			case reply.Error != nil:
				return fmt.Errorf("qemu: %s", reply.Error.Desc)
			case reply.Return != nil, execute == "" && reply.Greeting != nil:
				return nil
			}
		}
	}
	for _, step := range []string{"", "qmp_capabilities", command} {
		if err := exchange(step); err != nil {
			return err
		}
	}
	return nil
}
