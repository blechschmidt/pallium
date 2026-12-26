package network

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// idleTime is how long a relay has to do nothing until it certainly has nothing left to do.
const idleTime = 100 * time.Millisecond

// AwaitIdle waits until a relay has passed on everything from programs that have already ended: it has read everything that
// has arrived at its TCP sockets, and other computers have confirmed what it has sent. In contrast to [AwaitClosing], its
// connections can remain open, for example if it needs one for every server that a program has asked over UDP.
//
// The result says whether this is the case, because AwaitIdle gives up in the same cases as [AwaitDelivery].
func AwaitIdle(ctx context.Context, relay Relay) bool {
	last := time.Now()
	return sysutil.WaitWithProgress(ctx, deliveryInterval, deliveryPatience, func() (uint64, bool) {
		left, err := relay.backlog()
		if err != nil { // This is no reason to keep the session.
			slog.Warn("It is unknown whether everything that the programs have sent has arrived.", "error", err)
			return 0, true
		}
		if left > 0 || isRunning(relay.PID) {
			last = time.Now()
		}
		return left, time.Since(last) >= idleTime
	})
}

// backlog returns the number of bytes that are in the queues of the TCP sockets.
func (r Relay) backlog() (size uint64, _ error) {
	sockets, err := r.sockets()
	for _, s := range sockets {
		size += s.unconfirmed + s.unread
	}
	return size, err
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
