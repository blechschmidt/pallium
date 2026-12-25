// Package relay passes data on between two connections, and keeps track of sockets for protocols without connections.
package relay

import (
	"io"
	"net"
	"sync"
	"time"
)

// Stream is one of two connections. Its directions can end independently of each other.
type Stream interface {
	io.ReadWriteCloser
	// CloseWrite tells the other side that no more data follows. It can still send data itself.
	CloseWrite() error
	// Reset ends the connection in such a way that the other side notices an error. Read and Write return.
	Reset()
}

// Run passes data on in both directions until both have ended, and closes both connections. If one of them fails, Run
// resets the other one as well, so that nobody mistakes the data for complete.
func Run(a, b Stream) {
	pass := func(to, from Stream) {
		_, err := io.Copy(to, from)
		if err == nil {
			err = to.CloseWrite()
		}
		if err != nil {
			a.Reset()
			b.Reset()
		}
	}
	var other sync.WaitGroup
	other.Go(func() { pass(a, b) })
	pass(b, a)
	other.Wait()
	a.Close()
	b.Close()
}

// TCP is a connection of the kernel.
type TCP struct{ *net.TCPConn }

// Reset implements [Stream].
func (c TCP) Reset() {
	c.SetLinger(0)
	c.Close()
}

// KeepAlive makes both sides of an idle connection check whether it still exists. An idle connection survives an
// interruption of the network that is shorter than about ten minutes.
var KeepAlive = net.KeepAliveConfig{Enable: true, Idle: 2 * time.Minute, Interval: 75 * time.Second, Count: 9}
