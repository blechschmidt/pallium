package services

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
)

// fakeTor returns a connection to a server that sends the given lines after it has received a command. The function
// command returns this command after the server has ended.
func fakeTor(t *testing.T, lines ...string) (control *torControl, command func() string) {
	t.Helper()
	client, server := net.Pipe()
	received := make(chan string, 1)
	go func() {
		defer server.Close()
		line, _ := bufio.NewReader(server).ReadString('\n')
		received <- line
		for _, line := range lines {
			if _, err := fmt.Fprintf(server, "%s\r\n", line); err != nil {
				return
			}
		}
	}()
	control = newTorControl(client)
	t.Cleanup(func() { control.close() })
	return control, func() string { return <-received }
}

func TestTorCommands(t *testing.T) {
	t.Parallel()
	c, command := fakeTor(t, "250 OK")
	if err := c.command("SIGNAL RELOAD"); err != nil {
		t.Error(err)
	}
	if got := command(); got != "SIGNAL RELOAD\r\n" {
		t.Errorf("Tor has received %q", got)
	}
	c, _ = fakeTor(t, "552 Unrecognized option")
	if err := c.command("SETCONF Invalid=1"); err == nil || !strings.Contains(err.Error(), "552 Unrecognized option") {
		t.Errorf("a rejected command leads to the error %v", err)
	}
	c, _ = fakeTor(t)
	if err := c.command("AUTHENTICATE"); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("the end of the connection leads to the error %v", err)
	}
}

func TestWaitForDescriptors(t *testing.T) {
	t.Parallel()
	event := func(action, relay string) string {
		return fmt.Sprintf("650 HS_DESC %s address UNKNOWN $%s~name descriptor", action, relay)
	}
	for name, test := range map[string]struct {
		lines []string
		want  bool
	}{
		"one relay": {[]string{event("UPLOAD", "A"), event("UPLOADED", "A")}, true},
		"two relays": {[]string{
			event("UPLOAD", "A"), event("UPLOAD", "B"), event("UPLOADED", "A"), event("UPLOADED", "B")}, true},
		"other events": {[]string{
			"650 HS_DESC", "650 CIRC 1 BUILT", event("UPLOAD", "A"), "", event("UPLOADED", "A")}, true},
		"creation is no upload": {[]string{event("CREATED", "A")}, false},
		"one relay is missing":  {[]string{event("UPLOAD", "A"), event("UPLOAD", "B"), event("UPLOADED", "A")}, false},
		"failed upload":         {[]string{event("UPLOAD", "A"), event("FAILED", "A")}, false},
		"no events":             {nil, false},
	} {
		c, _ := fakeTor(t, append([]string{"250 OK"}, test.lines...)...)
		if err := c.command("SETEVENTS HS_DESC"); err != nil {
			t.Fatal(err)
		}
		if err := c.waitForDescriptors(t.Context()); (err == nil) != test.want {
			t.Errorf("%s: got the error %v", name, err)
		}
	}
}

func TestWaitForDescriptorsStopsWithTheContext(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer server.Close()
	c := newTorControl(client)
	defer c.close()
	reason := errors.New("too slow")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(reason)
	if err := c.waitForDescriptors(ctx); !errors.Is(err, reason) {
		t.Errorf("got the error %v", err)
	}
}
