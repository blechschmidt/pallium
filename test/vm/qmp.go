package vm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// qmpClient controls QEMU with the QEMU Machine Protocol.
type qmpClient struct {
	conn    net.Conn
	mu      sync.Mutex // held while a command is executed
	replies chan qmpMessage
	// closed is closed when QEMU closes the connection, which means that it has ended.
	closed chan struct{}
}

type qmpMessage struct {
	QMP    json.RawMessage `json:"QMP"` // greeting
	Return json.RawMessage `json:"return"`
	Error  *struct {
		Description string `json:"desc"`
	} `json:"error"`
	Event string `json:"event"`
	Data  struct {
		// Guest is whether the guest caused the event, for example by restarting.
		Guest bool `json:"guest"`
	} `json:"data"`
}

// newQMPClient waits until QEMU is ready to receive commands. onGuestEvent is called for each event that the guest has
// caused.
func newQMPClient(ctx context.Context, conn net.Conn, onGuestEvent func(name string)) (*qmpClient, error) {
	c := &qmpClient{conn: conn, replies: make(chan qmpMessage, 1), closed: make(chan struct{})}
	greeting := make(chan struct{})
	go func() {
		defer close(c.closed)
		decoder := json.NewDecoder(conn)
		for {
			var m qmpMessage
			if err := decoder.Decode(&m); err != nil {
				return
			}
			switch {
			case m.QMP != nil:
				close(greeting)
			case m.Event != "":
				if m.Data.Guest {
					onGuestEvent(m.Event)
				}
			default:
				c.replies <- m
			}
		}
	}()
	select {
	case <-greeting:
	case <-c.closed:
		return nil, errQEMUEnded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	_, err := c.execute(ctx, "qmp_capabilities", nil)
	return c, err
}

// errQEMUEnded is returned if QEMU does not run any more.
var errQEMUEnded = errors.New("QEMU has ended")

// execute runs a command and returns its result.
func (c *qmpClient) execute(ctx context.Context, command string, arguments map[string]any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	request := map[string]any{"execute": command}
	if arguments != nil {
		request["arguments"] = arguments
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.conn.Write(data); err != nil {
		return nil, fmt.Errorf("QEMU command %s: %w", command, err)
	}
	select {
	case reply := <-c.replies:
		if reply.Error != nil {
			return nil, fmt.Errorf("QEMU command %s: %s", command, reply.Error.Description)
		}
		return reply.Return, nil
	case <-c.closed:
		return nil, errQEMUEnded
	case <-ctx.Done():
		// The reply can still arrive, so the connection cannot be used any more.
		c.conn.Close()
		return nil, ctx.Err()
	}
}

// monitor runs a command of the interactive monitor and returns its output.
func (c *qmpClient) monitor(ctx context.Context, command string) (string, error) {
	result, err := c.execute(ctx, "human-monitor-command", map[string]any{"command-line": command})
	if err != nil {
		return "", err
	}
	var output string
	err = json.Unmarshal(result, &output)
	return output, err
}
