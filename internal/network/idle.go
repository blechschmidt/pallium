package network

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// idleTime is how long a relay has to do nothing until it certainly has nothing left to do.
	idleTime = 100 * time.Millisecond
	// minIdleChecks is how often this has to be observed. If the current process gets little processor time, a single check
	// after a long time could be the only moment in which the relay does nothing.
	minIdleChecks = 3
)

// Memory says in which connections a relay can have data in its own memory, although it is doing nothing, and for how long.
type Memory struct {
	// Port is the one at which the relay accepts connections, if it is a proxy. It closes them when it has passed everything
	// on, but only if the server ends the connection as well. A connection that remains is therefore a reason to wait, but
	// not a sign of lost data.
	Port uint16
	// Server is the proxy that the relay uses, if it accepts connections of programs before the proxy is ready for them. In
	// this case, the proxy has sent at least the given number of bytes.
	Server netip.AddrPort
	Reply  uint64
	// Patience is the time after which it is futile to wait for the relay, because it does not make any progress. If it is
	// zero, this is the usual time.
	Patience time.Duration
}

// AwaitIdle waits until a relay has passed on everything from programs that have already ended: it has read everything that
// has arrived at its TCP sockets, and other computers have confirmed what it has sent. In contrast to [AwaitClosing], its
// connections can remain open, for example if it needs one for every server that a program has asked over UDP.
//
// The result says whether everything has been passed on, because AwaitIdle gives up in the same cases as [AwaitDelivery].
func AwaitIdle(ctx context.Context, relay Relay, memory Memory) bool {
	lastWork, idleChecks := time.Now(), 0 // when the relay had something to do, and the number of checks since then
	isIdle := func() bool { return idleChecks >= minIdleChecks && time.Since(lastWork) >= idleTime }
	return sysutil.WaitWithProgress(ctx, deliveryInterval, cmp.Or(memory.Patience, deliveryPatience), func() (workload, bool) {
		left, running, err := relay.workload(memory)
		if err != nil { // This is no reason to keep the session.
			slog.Warn("It is unknown whether everything that the programs have sent has arrived.", "error", err)
			return workload{}, true
		}
		idleChecks++
		if running || left.bytes > 0 || left.missing > 0 {
			lastWork, idleChecks = time.Now(), 0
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
	sockets, err := r.socketsOf(pids, nft.TCP)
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
	var established []socket
	for _, s := range sockets {
		switch {
		case s.remote != server:
		case s.state == unix.BPF_TCP_SYN_SENT:
			missing += reply + 1
		case s.state == unix.BPF_TCP_ESTABLISHED:
			established = append(established, s)
		}
	}
	details, err := r.details(established)
	for _, d := range details {
		missing += reply - min(reply, d.Bytes_received)
	}
	return missing, err
}

// details returns what else the kernel knows about TCP connections. In rare cases, some of them are missing.
func (r Relay) details(sockets []socket) ([]*netlink.TCPInfo, error) {
	if len(sockets) == 0 {
		return nil, nil
	}
	inodes := make(map[uint64]bool, len(sockets))
	for _, s := range sockets {
		inodes[s.inode] = true
	}
	var details []*netlink.TCPInfo
	err := r.Space.Do(func() error {
		for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} { // A socket for IPv6 can have a connection over IPv4.
			connections, err := netlink.SocketDiagTCPInfo(family)
			if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
				return fmt.Errorf("cannot determine the state of the TCP connections: %w", err)
			}
			for _, c := range connections {
				if inodes[uint64(c.InetDiagMsg.INode)] && c.TCPInfo != nil {
					details = append(details, c.TCPInfo)
				}
			}
		}
		return nil
	})
	return details, err
}

// AwaitSettling waits until the given time has passed since the relay has sent something. This is necessary if other
// computers only pass its data on as long as the relay exists, and if they do not confirm it.
func AwaitSettling(relay Relay, settling time.Duration) error {
	passed, err := relay.sinceSending()
	time.Sleep(settling - passed)
	return err
}

// sinceSending returns the time since the relay has sent something over one of its TCP connections. If it has none, or if
// this is unknown, the time is endless.
func (r Relay) sinceSending() (time.Duration, error) {
	const endless = time.Duration(math.MaxInt64)
	sockets, err := r.sockets()
	if err != nil {
		return endless, err
	}
	// For a socket that waits for connections, the kernel would always return the current time.
	details, err := r.details(slices.DeleteFunc(sockets, socket.listens))
	passed := endless
	for _, d := range details {
		passed = min(passed, time.Duration(d.Last_data_sent)*time.Millisecond)
	}
	return passed, err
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
