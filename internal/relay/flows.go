package relay

import (
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// flowTimeout is the time after which an unused flow ends. RFC 4787 recommends this value.
	flowTimeout = 5 * time.Minute
	// queryTimeout applies if the last packet was a DNS query. Many programs use a new socket for each one.
	queryTimeout = 20 * time.Second
	dnsPort      = 53
	// maxFlows limits the number of flows in a table.
	maxFlows = 4096
)

// Flows is a table of sockets for a protocol without connections, such as UDP. Nobody says when such a socket is not
// necessary any more, so it ends after some time without packets. If there are too many of them, a further one replaces
// that which has been unused for the longest time.
type Flows[Key comparable] struct {
	limit int

	mu     sync.Mutex
	active map[Key]*Flow
}

// NewFlows returns an empty table.
func NewFlows[Key comparable]() *Flows[Key] {
	limit := uint64(maxFlows)
	var files unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &files); err == nil {
		limit = min(limit, files.Cur/2) // Other connections need files, too.
	}
	return &Flows[Key]{limit: int(limit), active: make(map[Key]*Flow)}
}

// Flow is a socket in a table.
type Flow struct {
	// Conn must only be closed by the table.
	Conn *net.UDPConn
	// lastUse is the time of the last packet in nanoseconds since 1970.
	lastUse atomic.Int64
	// timeout is the time after which the flow ends if there are no further packets.
	timeout atomic.Int64
}

// Send sends a packet to the given port of a server. The address is nil if the socket has a connection. If it is not
// possible to send without waiting, the packet is lost.
func (f *Flow) Send(data []byte, port uint16, to unix.Sockaddr) error {
	timeout := flowTimeout
	if port == dnsPort {
		timeout = queryTimeout
	}
	f.use(timeout)
	raw, err := f.Conn.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		// The kernel reports the error of an earlier packet in the next call, whatever its destination is.
		for range 2 {
			if sendErr = unix.Sendto(int(fd), data, unix.MSG_DONTWAIT, to); sendErr == nil {
				break
			}
		}
		return true
	})
	return errors.Join(err, sendErr)
}

// use says that a flow is in use. It ends if there are no further packets for the given time.
func (f *Flow) use(timeout time.Duration) {
	f.timeout.Store(int64(timeout))
	f.Continue()
}

// Continue says that a packet has arrived, so the flow is still in use.
func (f *Flow) Continue() { f.lastUse.Store(time.Now().UnixNano()) }

func (f *Flow) end() time.Time { return time.Unix(0, f.lastUse.Load()+f.timeout.Load()) }

// Get returns the flow with the given key. If there is none, the first function has to open the socket. The second one
// processes a packet that has arrived, and returns the error if there is none because the socket has been closed or its
// deadline has passed. It is called again and again, but not at the same time.
func (f *Flows[Key]) Get(key Key, open func() (*net.UDPConn, error), receive func(*Flow) error) (*Flow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if existing := f.active[key]; existing != nil {
		return existing, nil
	}
	if len(f.active) >= f.limit {
		f.removeOldest()
	}
	conn, err := open()
	if err != nil {
		return nil, err
	}
	created := &Flow{Conn: conn}
	created.use(flowTimeout)
	f.active[key] = created
	go f.receive(key, created, receive)
	return created, nil
}

// Close ends all flows.
func (f *Flows[Key]) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, flow := range f.active {
		flow.Conn.Close() // ends the method receive
	}
}

func (f *Flows[Key]) removeOldest() {
	var oldest *Flow
	var oldestKey Key
	for key, flow := range f.active {
		if oldest == nil || flow.lastUse.Load() < oldest.lastUse.Load() {
			oldest, oldestKey = flow, key
		}
	}
	if oldest != nil {
		delete(f.active, oldestKey)
		oldest.Conn.Close() // ends the method receive
	}
}

// receive processes all packets of a flow until it ends.
func (f *Flows[Key]) receive(key Key, flow *Flow, receive func(*Flow) error) {
	defer func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.active[key] == flow {
			delete(f.active, key)
		}
		flow.Conn.Close()
	}()
	for {
		end := flow.end()
		if !end.After(time.Now()) {
			return
		}
		flow.Conn.SetReadDeadline(end)
		var err error
		for err == nil {
			err = receive(flow)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
	}
}
