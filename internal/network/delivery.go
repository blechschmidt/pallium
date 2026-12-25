package network

import (
	"context"
	"fmt"
	"log/slog"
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
	// deliveryPatience is the time after which it is futile to wait for computers that do not confirm anything.
	deliveryPatience = 2 * time.Second
)

// AwaitDelivery waits until other computers have received what the programs in the network namespace had sent before they
// closed their TCP connections. A program can end before that, because it relies on the kernel to deliver everything. If
// its network disappeared at the same time, the data would get lost.
//
// AwaitDelivery gives up if nobody confirms the receipt of anything any more, or if the context ends.
func AwaitDelivery(ctx context.Context, space Space) {
	left, complete := await(ctx, func() (sockets []socket, err error) {
		err = space.Do(func() (err error) {
			sockets, err = listSockets(nft.TCP)
			return err
		})
		return slices.DeleteFunc(sockets, func(s socket) bool { return !s.isClosing() }), err
	})
	if data := left.data(); !complete && data > 0 {
		slog.Warn("Other computers have not received everything that the programs have sent.", "bytes", data)
	}
}

// AwaitClosing waits until a process in the current network namespace has ended its direction of all TCP connections. If
// it is a network stack in user space, it has passed on everything from programs that have already ended. The result says
// whether this is the case, because AwaitClosing gives up in the same cases as AwaitDelivery.
func AwaitClosing(ctx context.Context, pid int) bool {
	_, complete := await(ctx, func() ([]socket, error) {
		own, err := socketsOf(pid)
		if err != nil {
			return nil, err
		}
		sockets, err := listSockets(nft.TCP)
		return slices.DeleteFunc(sockets, func(s socket) bool {
			_, isOwn := own[s.inode]
			return !isOwn || !s.isOpen()
		}), err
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
}

// data returns the number of bytes without the ends of the streams.
func (b backlog) data() uint64 { return b.unconfirmed - uint64(b.connections) }

// await waits until the function does not find any sockets any more.
func await(ctx context.Context, find func() ([]socket, error)) (left backlog, complete bool) {
	complete = sysutil.WaitWithProgress(ctx, deliveryInterval, deliveryPatience, func() (backlog, bool) {
		sockets, err := find()
		if err != nil { // This is no reason to keep the session.
			slog.Warn("It is unknown whether everything that the programs have sent has arrived.", "error", err)
			sockets = nil
		}
		left = sumBacklog(sockets)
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

// isClosing says whether the local program has ended its direction of a TCP connection, but the other side has not
// confirmed this yet.
func (s socket) isClosing() bool {
	return s.state == unix.BPF_TCP_FIN_WAIT1 || s.state == unix.BPF_TCP_CLOSING || s.state == unix.BPF_TCP_LAST_ACK
}

// isOpen says whether the local program can still send data over a TCP connection.
func (s socket) isOpen() bool {
	return s.state == unix.BPF_TCP_ESTABLISHED || s.state == unix.BPF_TCP_CLOSE_WAIT
}
