// Package relay passes data on between two connections, and keeps track of sockets for protocols without connections.
package relay

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// deliveryTimeout limits how long the last data before an interruption can take to arrive. Tests use a shorter time.
var deliveryTimeout = 5 * time.Second

// deliveryInterval is the time between two checks whether it has arrived.
const deliveryInterval = 2 * time.Millisecond

// Stream is one of two connections. Its directions can end independently of each other. Only one goroutine at a time can
// receive data, and only one can send data.
type Stream interface {
	// Receive waits for data from the other side. Return the buffer with [ReturnBuffer] as soon as possible. The error is
	// io.EOF if the other side has said that no more data follows, and never if the connection has been interrupted.
	Receive() ([]byte, error)
	// Ended says whether the other side cannot send anything any more, because it has said so or because the connection has
	// been interrupted. Receive can still return what has arrived before that.
	Ended() bool
	// AwaitInterruption waits until the connection does not exist any more. The result is false if both directions have
	// ended regularly, or if the current process has closed the connection. Call it only after Receive has returned io.EOF.
	AwaitInterruption() bool
	// Send sends data to the other side.
	Send(data []byte) error
	// CloseWrite tells the other side that no more data follows. It can still send data itself.
	CloseWrite() error
	// Delivered says whether the computer of the other side has confirmed the receipt of all data. If the connection does
	// not exist any more, the result is true.
	Delivered() bool
	// Reset ends the connection in such a way that the other side notices an error. Receive and Send return. If the other side
	// has not received everything yet that precedes CloseWrite, it still gets the rest, and only notices the error when it sends
	// something.
	Reset()
	// Close releases the connection after both directions have ended.
	Close() error
}

// run passes data on in both directions until both have ended, and closes both connections. It calls the function as soon as
// b has everything that a has sent, or never will have. This can happen more than once.
//
// If one of them is interrupted, run interrupts the other one as well, so that nobody mistakes the data for complete.
// Before that, the other side gets everything that has arrived so far. For example, a server can reject a request and
// close the connection while the client is still sending.
func run(a, b Stream, complete func()) {
	toA := &direction{to: a, from: b, ended: make(chan struct{})}
	toB := &direction{to: b, from: a, ended: make(chan struct{})}
	var other sync.WaitGroup
	other.Go(func() { toA.pass(toB, func() {}) })
	toB.pass(toA, complete)
	other.Wait()
}

// direction is one of the two directions between two connections.
type direction struct {
	to, from Stream
	ended    chan struct{} // closed when there is no more data
	regular  bool          // whether the sender has ended the stream itself. This is valid as soon as ended is closed.
}

func (d *direction) hasEnded() bool {
	select {
	case <-d.ended:
		return true
	default:
		return false
	}
}

// pass passes data on until the end of the direction. If this is the regular end of both, it closes both connections, and
// after an interruption, it resets them.
func (d *direction) pass(opposite *direction, complete func()) {
	receiveErr, sendErr := transfer(d.to, d.from)
	d.regular = receiveErr == nil && sendErr == nil
	close(d.ended)
	if d.regular {
		complete()
		if opposite.hasEnded() {
			if opposite.regular {
				d.from.Close()
				d.to.Close()
			}
			return
		}
		// Nobody receives anything from this connection any more, so an interruption would go unnoticed.
		if !d.from.AwaitInterruption() {
			return
		}
	}
	defer complete()
	ctx, cancel := context.WithTimeout(context.Background(), deliveryTimeout)
	defer cancel()
	if sendErr != nil {
		// Nobody needs the data from the sender any more. But if it filled the receive buffer, Linux could reject everything
		// that arrives, even the confirmations for the opposite direction.
		var discarding sync.WaitGroup
		discarding.Go(func() { discard(d.from) })
		defer discarding.Wait()
		// What the other side has sent before the interruption is still being passed on.
		select {
		case <-opposite.ended:
		case <-ctx.Done():
		}
	}
	sysutil.WaitFor(ctx, deliveryInterval, func() bool { return d.to.Delivered() && d.from.Delivered() })
	d.to.Reset()
	d.from.Reset()
}

// transfer passes data on until the regular end, or until one of the connections is interrupted. The system call splice
// would be a little faster, but it never gets past urgent data.
func transfer(to, from Stream) (receiveErr, sendErr error) {
	for {
		data, err := from.Receive()
		if err == io.EOF {
			return nil, to.CloseWrite()
		}
		if err != nil {
			return err, nil
		}
		err = to.Send(data)
		ReturnBuffer(data)
		if err != nil {
			return nil, err
		}
	}
}

// discard receives data until the stream ends, or until it is reset.
func discard(from Stream) {
	for {
		data, err := from.Receive()
		if err != nil {
			return
		}
		ReturnBuffer(data)
	}
}

// KeepAlive makes both sides of an idle connection check whether it still exists. An idle connection survives an
// interruption of the network that is shorter than about ten minutes.
var KeepAlive = net.KeepAliveConfig{Enable: true, Idle: 2 * time.Minute, Interval: 75 * time.Second, Count: 9}
