package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// idleTime is how long a relay has to do nothing until it certainly has nothing left to do.
const idleTime = 100 * time.Millisecond

// Memory says in which connections a relay can have data in its own memory, although it is doing nothing.
type Memory struct {
	// Port is the one at which the relay accepts connections, if it is a proxy. It closes them when it has passed everything
	// on, but only if the server ends the connection as well. A connection that remains is therefore a reason to wait, but
	// not a sign of lost data.
	Port uint16
	// Server is the proxy that the relay uses, if it accepts connections of programs before the proxy is ready for them. In
	// this case, the proxy has sent at least the given number of bytes.
	Server netip.AddrPort
	Reply  uint64
}

// AwaitIdle waits until a relay has passed on everything from programs that have already ended: it has read everything that
// has arrived at its TCP sockets, and other computers have confirmed what it has sent. In contrast to [AwaitClosing], its
// connections can remain open, for example if it needs one for every server that a program has asked over UDP.
//
// The result says whether everything has been passed on, because AwaitIdle gives up in the same cases as [AwaitDelivery].
func AwaitIdle(ctx context.Context, relay Relay, memory Memory) bool {
	last := time.Now()
	isIdle := func() bool { return time.Since(last) >= idleTime }
	return sysutil.WaitWithProgress(ctx, deliveryInterval, deliveryPatience, func() (workload, bool) {
		left, running, err := relay.workload(memory)
		if err != nil { // This is no reason to keep the session.
			slog.Warn("It is unknown whether everything that the programs have sent has arrived.", "error", err)
			return workload{}, true
		}
		if running || left.bytes > 0 || left.missing > 0 {
			last = time.Now()
		}
		return left, left.clients == 0 && isIdle()
	}) || isIdle()
}

// workload is what a relay still has to do.
type workload struct {
	bytes   uint64 // in the queues of its TCP sockets
	missing uint64 // See missing.
	clients int    // connections that it has accepted at its port
}

// workload also says whether one of the processes is running instead of waiting for something.
func (r Relay) workload(memory Memory) (left workload, running bool, _ error) {
	pids, err := r.PIDs()
	if err != nil {
		return left, false, err
	}
	sockets, err := r.socketsOf(pids)
	for _, s := range sockets {
		left.bytes += s.unconfirmed + s.unread
		if memory.Port != 0 && s.local.Port() == memory.Port && !s.listens() {
			left.clients++
		}
	}
	if err == nil && memory.Server.IsValid() {
		left.missing, err = r.missing(sockets, memory.Server, memory.Reply)
	}
	return left, slices.ContainsFunc(pids, isRunning), err
}

// missing returns the number of bytes that a proxy still has to send until it is ready, in all connections. As long as it
// has not even accepted a connection, this counts as one more.
func (r Relay) missing(sockets []socket, server netip.AddrPort, reply uint64) (missing uint64, _ error) {
	server = netip.AddrPortFrom(server.Addr().Unmap().WithZone(""), server.Port())
	established := make(map[uint64]bool)
	for _, s := range sockets {
		switch {
		case s.remote != server:
		case s.state == unix.BPF_TCP_SYN_SENT:
			missing += reply + 1
		case s.state == unix.BPF_TCP_ESTABLISHED:
			established[s.inode] = true
		}
	}
	if len(established) == 0 {
		return missing, nil
	}
	family := uint8(unix.AF_INET)
	if server.Addr().Is6() {
		family = unix.AF_INET6
	}
	err := r.Space.Do(func() error {
		connections, err := netlink.SocketDiagTCPInfo(family)
		for _, c := range connections {
			if established[uint64(c.InetDiagMsg.INode)] && c.TCPInfo != nil && c.TCPInfo.Bytes_received < reply {
				missing += reply - c.TCPInfo.Bytes_received
			}
		}
		if errors.Is(err, netlink.ErrDumpInterrupted) {
			return nil // The next attempt follows immediately.
		}
		return err
	})
	if err != nil {
		return missing, fmt.Errorf("cannot determine the state of the connections with the proxy: %w", err)
	}
	return missing, nil
}

// isRunning says whether one of the threads of a process is not waiting for anything other than a processor or a disk.
func isRunning(pid int) bool {
	files, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/stat", pid))
	if err != nil {
		return false
	}
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			continue // The thread has ended.
		}
		// The state follows the name, which can contain any characters.
		if end := bytes.LastIndex(content, []byte(") ")); end >= 0 && end+2 < len(content) {
			if state := content[end+2]; state == 'R' || state == 'D' {
				return true
			}
		}
	}
	return false
}

// StopRelay ends a program that passes data on for programs that have already ended, as soon as nothing is left to do. If
// other computers do not receive everything in time, they get to know this. The function says whether the program has
// finished, see for example [AwaitIdle].
func StopRelay(program *sysutil.Program, timeout, grace time.Duration, await func(context.Context) bool) error {
	select {
	case <-program.Done(): // Its process ID can already belong to another one.
		return nil
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if !await(ctx) {
		slog.Warn("Servers have not received everything that the programs have sent.", "program", program.Name())
		if err := program.WithPID(ResetOnExit); err != nil {
			slog.Debug("servers can mistake the end of the program for the end of its data", "error", err)
		}
	}
	return program.Stop(grace)
}
