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
	// Send sends data to the other side.
	Send(data []byte) error
	// CloseWrite tells the other side that no more data follows. It can still send data itself.
	CloseWrite() error
	// Delivered says whether the computer of the other side has confirmed the receipt of all data. If the connection does
	// not exist any more, the result is true.
	Delivered() bool
	// Reset ends the connection in such a way that the other side notices an error. Receive and Send return.
	Reset()
	// Close releases the connection after both directions have ended.
	Close() error
}

// Run passes data on in both directions until both have ended, and closes both connections.
//
// If one of them is interrupted, Run interrupts the other one as well, so that nobody mistakes the data for complete.
// Before that, the other side gets everything that has arrived so far. For example, a server can reject a request and
// close the connection while the client is still sending.
func Run(a, b Stream) { run(a, b, func() {}) }

// run is like [Run]. It calls the function as soon as b has everything that a has sent, or never will have.
func run(a, b Stream, complete func()) {
	fromA, fromB := make(chan struct{}), make(chan struct{})
	var other sync.WaitGroup
	other.Go(func() { pass(a, b, fromB, fromA) })
	pass(b, a, fromA, fromB)
	complete()
	other.Wait()
	a.Close()
	b.Close()
}

// pass passes data on in one direction. It closes the first channel when there is no more data. The other channel belongs
// to the opposite direction.
func pass(to, from Stream, done chan<- struct{}, opposite <-chan struct{}) {
	receiveErr, sendErr := transfer(to, from)
	close(done)
	if receiveErr == nil && sendErr == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), deliveryTimeout)
	defer cancel()
	if sendErr != nil {
		// What the other side has sent before the interruption is still being passed on.
		select {
		case <-opposite:
		case <-ctx.Done():
		}
	}
	sysutil.WaitFor(ctx, deliveryInterval, func() bool { return to.Delivered() && from.Delivered() })
	to.Reset()
	from.Reset()
}

// transfer passes data on until the regular end, or until one of the connections is interrupted.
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

// KeepAlive makes both sides of an idle connection check whether it still exists. An idle connection survives an
// interruption of the network that is shorter than about ten minutes.
var KeepAlive = net.KeepAliveConfig{Enable: true, Idle: 2 * time.Minute, Interval: 75 * time.Second, Count: 9}
