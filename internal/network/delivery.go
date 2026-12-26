package network

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// deliveryInterval is the time between two checks whether everything has arrived.
	deliveryInterval = 10 * time.Millisecond
	// relayInterval is the same for the sockets of relays, because the host can have many others.
	relayInterval = 100 * time.Millisecond
)

// deliveryPatience is the time after which it is futile to wait for computers that do not confirm anything. Tests use a
// shorter time.
var deliveryPatience = 2 * time.Second

// Relay passes data on for others. It consists of one or more processes.
type Relay struct {
	// Space is the network namespace of the sockets.
	Space Space
	// PIDs returns the processes. Those that do not exist any more have no influence.
	PIDs func() ([]int, error)
}

// RelayOf returns a relay that consists of a single process.
func RelayOf(space Space, pid int) Relay {
	return Relay{Space: space, PIDs: func() ([]int, error) { return []int{pid}, nil }}
}

// sockets returns the TCP sockets of the processes.
func (r Relay) sockets() ([]socket, error) {
	pids, err := r.PIDs()
	if err != nil {
		return nil, err
	}
	return r.socketsOf(pids, nft.TCP)
}

// socketsOf returns the sockets of some of the processes.
func (r Relay) socketsOf(pids []int, protocol nft.Protocol) (own []socket, _ error) {
	inodes := make(map[uint64]int)
	for _, pid := range pids {
		sockets, err := socketsOf(pid)
		if err != nil {
			return nil, err
		}
		maps.Copy(inodes, sockets)
	}
	if len(inodes) == 0 {
		return nil, nil
	}
	err := r.Space.Do(func() (err error) {
		own, err = listSockets(protocol)
		return err
	})
	return slices.DeleteFunc(own, func(s socket) bool {
		_, isOwn := inodes[s.inode]
		return !isOwn
	}), err
}

// AwaitDelivery waits until other computers have received everything from the TCP connections in the network namespace. Its
// programs must have ended. They do not wait themselves, because they rely on the kernel to deliver their data. If the
// network disappeared at the same time as the programs, the data would get lost.
//
// AwaitDelivery gives up if nobody confirms the receipt of anything any more, or if the context ends. The relays, which
// include the current process, can pass the data on. They take more only after they have got rid of a large part of what
// they already have. In the meantime, it counts what other computers confirm to them.
func AwaitDelivery(ctx context.Context, space Space, relays ...Relay) {
	relayed := watchRelays(append([]Relay{RelayOf(Current, os.Getpid())}, relays...))
	left, complete := await(ctx, func() (left backlog, _ error) {
		own, err := socketsOf(os.Getpid())
		if err != nil {
			return left, err
		}
		var sockets []socket
		err = space.Do(func() (err error) {
			sockets, err = listSockets(nft.TCP)
			return err
		})
		left = sumBacklog(selectClosing(sockets, own))
		if left.connections > 0 {
			left.relayed = relayed()
		}
		return left, err
	})
	if data := left.data(); !complete && data > 0 {
		slog.Warn("Other computers have not received everything that the programs have sent.", "bytes", data)
	}
}

// watchRelays returns a function whose result changes when other computers have confirmed something to one of the relays.
func watchRelays(relays []Relay) func() uint64 {
	var unconfirmed uint64
	var last time.Time
	return func() uint64 {
		if time.Since(last) >= relayInterval {
			unconfirmed = 0
			for _, relay := range relays {
				sockets, err := relay.sockets()
				if err != nil { // This only makes the end of the session less patient.
					slog.Debug("cannot observe a process that passes data on", "error", err)
				}
				for _, s := range sockets {
					unconfirmed += s.unconfirmed
				}
			}
			last = time.Now()
		}
		return unconfirmed
	}
}

// AwaitClosing waits until a relay has ended its direction of all TCP connections. If it is a network stack in user space,
// it has passed on everything from programs that have already ended. The result says whether this is the case, because
// AwaitClosing gives up in the same cases as AwaitDelivery.
//
// If early is true, the relay receives data from programs before it is connected with the server. In this case,
// AwaitClosing waits for connections that are still being established, too.
func AwaitClosing(ctx context.Context, relay Relay, early bool) bool {
	_, complete := await(ctx, func() (backlog, error) {
		sockets, err := relay.sockets()
		return sumBacklog(slices.DeleteFunc(sockets, func(s socket) bool {
			return !s.isOpen() && !(early && s.state == unix.BPF_TCP_SYN_SENT)
		})), err
	})
	return complete
}

// ResetOnExit makes the kernel reset the open TCP connections of a process when it ends. Otherwise, the other sides would
// think that they have received everything.
func ResetOnExit(pid int) error {
	process, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return os.NewSyscallError("pidfd_open", err)
	}
	defer unix.Close(process)
	sockets, err := socketsOf(pid)
	if err != nil {
		return err
	}
	for _, fd := range sockets {
		if err := resetOnExit(process, fd); err != nil {
			return fmt.Errorf("cannot change a socket of the process %d: %w", pid, err)
		}
	}
	return nil
}

// resetOnExit does this for a single file of the process.
func resetOnExit(process, fd int) error {
	own, err := unix.PidfdGetfd(process, fd, 0)
	if err == unix.EBADF {
		return nil // The process has closed the file.
	}
	if err != nil {
		return os.NewSyscallError("pidfd_getfd", err)
	}
	defer unix.Close(own)
	info, err := unix.GetsockoptTCPInfo(own, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil || !(socket{state: info.State}).isOpen() {
		return nil // This is another kind of socket, or the kernel continues to deliver its data.
	}
	err = unix.SetsockoptLinger(own, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})
	return os.NewSyscallError("setsockopt", err)
}

// socketsOf returns the sockets that a process uses: the file descriptor for each inode. If it has ended, there are none.
func socketsOf(pid int) (map[uint64]int, error) {
	files, err := filepath.Glob(fmt.Sprintf("/proc/%d/fd/*", pid))
	if err != nil {
		return nil, err
	}
	sockets := make(map[uint64]int)
	for _, file := range files {
		target, err := os.Readlink(file)
		if err != nil {
			continue // The process has closed the file.
		}
		var inode uint64
		if _, err := fmt.Sscanf(target, "socket:[%d]", &inode); err != nil {
			continue
		}
		if sockets[inode], err = strconv.Atoi(filepath.Base(file)); err != nil {
			return nil, err
		}
	}
	return sockets, nil
}

// backlog describes the connections for which something is left to do.
type backlog struct {
	connections int
	unconfirmed uint64 // See socket.
	// relayed changes when a process that passes the data on has made progress.
	relayed uint64
}

// data returns the number of bytes without the ends of the streams.
func (b backlog) data() uint64 { return b.unconfirmed - uint64(b.connections) }

// await waits until the function does not find any connections any more.
func await(ctx context.Context, find func() (backlog, error)) (left backlog, complete bool) {
	complete = sysutil.WaitWithProgress(ctx, deliveryInterval, deliveryPatience, func() (backlog, bool) {
		var err error
		if left, err = find(); err != nil { // This is no reason to keep the session.
			slog.Warn("It is unknown whether everything that the programs have sent has arrived.", "error", err)
			left = backlog{}
		}
		return left, left.connections == 0
	})
	return left, complete
}

func sumBacklog(sockets []socket) (left backlog) {
	for _, s := range sockets {
		left.connections++
		left.unconfirmed += max(s.unconfirmed, 1)
	}
	return left
}

// selectClosing returns the TCP connections of programs that have ended, as far as the other side has not confirmed the
// end of the stream yet. The own sockets are those of the current process, see socketsOf.
func selectClosing(sockets []socket, own map[uint64]int) []socket {
	listening := listeningPorts(sockets)
	var closing []socket
	for _, s := range sockets {
		// With Multipath TCP, the end of the stream follows only after the last data. Until then, the connection looks as if a
		// program could still use it. The same applies to one that is waiting for a server to accept it.
		_, isOwn := own[s.inode]
		isAbandoned := s.isOpen() && !isOwn && !listening[s.local.Port()]
		if s.isClosing() || isAbandoned {
			closing = append(closing, s)
		}
	}
	return closing
}

// isClosing says whether the end of the stream to the other side is on its way.
func (s socket) isClosing() bool {
	return s.state == unix.BPF_TCP_FIN_WAIT1 || s.state == unix.BPF_TCP_CLOSING || s.state == unix.BPF_TCP_LAST_ACK
}

// isOpen says whether the local program can still send data over a TCP connection.
func (s socket) isOpen() bool {
	return s.state == unix.BPF_TCP_ESTABLISHED || s.state == unix.BPF_TCP_CLOSE_WAIT
}
