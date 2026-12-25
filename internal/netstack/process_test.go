package netstack

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// startProcess starts a stack in a process of its own, and returns the other end of its device.
func startProcess(t *testing.T, ctx context.Context, config Config) (*Process, *os.File, *sysutil.Cleanup, error) {
	t.Helper()
	inner, outer := newDevices(t)
	cleanup := &sysutil.Cleanup{}
	t.Cleanup(func() { cleanup.Run() })
	process, err := Start(ctx, outer, config, false, cleanup)
	outer.Close() // The process has a reference of its own.
	return process, inner, cleanup, err
}

func TestProcess(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			io.WriteString(conn, "hello")
			conn.Close()
		}
	}()
	config := newConfig(listener.Addr().(*net.TCPAddr).AddrPort())
	expectEnd := func(t *testing.T, process *Process, want string) {
		t.Helper()
		select {
		case <-process.Done():
		case <-time.After(testTimeout):
			t.Fatal("The process does not end.")
		}
		if err := process.Wait(); err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %q", err, want)
		}
	}

	t.Run("end of the device", func(t *testing.T) {
		process, device, _, err := startProcess(t, t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialTCP(t, newProgramsAt(t, device), versions[0].server())
		if err != nil {
			t.Fatal(err)
		}
		if answer, err := io.ReadAll(conn); err != nil || string(answer) != "hello" {
			t.Errorf("The server has answered %q: %v", answer, err)
		}
		device.Close()
		expectEnd(t, process, "the user-mode network stack has ended: exit status 1")
	})
	t.Run("cleanup", func(t *testing.T) {
		// The context applies only to the start.
		ctx, cancel := context.WithCancel(t.Context())
		process, _, cleanup, err := startProcess(t, ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		select {
		case <-process.Done():
			t.Error("The process has ended:", process.Wait())
		case <-time.After(300 * time.Millisecond):
		}
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		expectEnd(t, process, "the user-mode network stack has ended: signal: terminated")
	})
	t.Run("missing interface", func(t *testing.T) {
		config := config
		config.Interface = "missing0"
		const want = "cannot start the user-mode network stack: cannot use the network interface missing0: no such device"
		if _, _, _, err := startProcess(t, t.Context(), config); err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %q", err, want)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		t.Setenv(hangVariable, "1")
		ctx, cancel := context.WithCancelCause(t.Context())
		reason := errors.New("the reason")
		time.AfterFunc(100*time.Millisecond, func() { cancel(reason) })
		if _, _, _, err := startProcess(t, ctx, config); !errors.Is(err, reason) {
			t.Errorf("got the error %v, want %v", err, reason)
		}
	})
}

func TestWithNumericZone(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	for address, want := range map[string]string{
		"[fe80::1%lo]:53": netip.AddrPortFrom(netip.MustParseAddr("fe80::1").WithZone(strconv.Itoa(loopback.Index)), 53).String(),
		"[fe80::1%7]:53":  "[fe80::1%7]:53",
		"[fe80::1]:53":    "[fe80::1]:53",
		"127.0.0.1:53":    "127.0.0.1:53",
	} {
		if got := withNumericZone(netip.MustParseAddrPort(address)); got.String() != want {
			t.Errorf("got %s for %s, want %s", got, address, want)
		}
	}
}
