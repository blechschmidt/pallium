package relay

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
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

// Socket is the socket of a [Flow], usually a *net.UDPConn.
type Socket interface {
	syscall.Conn
	SetReadDeadline(time.Time) error
	// Close makes everybody return who waits for a packet.
	Close() error
}

// Flows is a table of sockets for a protocol without connections, such as UDP. Nobody says when such a socket is not
// necessary any more, so it ends after some time without packets. If there are too many of them, a further one replaces
// that which has been unused for the longest time.
type Flows[Key comparable, Conn Socket] struct {
	limit int

	mu     sync.Mutex
	active map[Key]*Flow[Conn]
}

// NewFlows returns an empty table. Each of its flows needs the given number of files.
func NewFlows[Key comparable, Conn Socket](files int) *Flows[Key, Conn] {
	limit := uint64(maxFlows)
	var available unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &available); err == nil {
		limit = min(limit, available.Cur/2/uint64(files)) // Other connections need files, too.
	}
	return &Flows[Key, Conn]{limit: int(limit), active: make(map[Key]*Flow[Conn])}
}

// Flow is a socket in a table.
type Flow[Conn Socket] struct {
	// Conn must only be closed by the table, unless it does not work any more. This removes the flow.
	Conn Conn
	// lastUse is the time of the last packet in nanoseconds since 1970.
	lastUse atomic.Int64
	// timeout is the time after which the flow ends if there are no further packets.
	timeout atomic.Int64
}

// Send sends a packet to the given port of a server. The address is nil if the socket has a connection. If it is not
// possible to send without waiting, the packet is lost.
func (f *Flow[Conn]) Send(data []byte, port uint16, to unix.Sockaddr) error {
	f.Use(port)
	return send(f.Conn, data, nil, to)
}

// Use says that there is a packet for the given port of a server. Send includes this.
func (f *Flow[Conn]) Use(port uint16) {
	timeout := flowTimeout
	if port == dnsPort {
		timeout = queryTimeout
	}
	f.use(timeout)
}

// use says that a flow is in use. It ends if there are no further packets for the given time.
func (f *Flow[Conn]) use(timeout time.Duration) {
	f.timeout.Store(int64(timeout))
	f.Continue()
}

// Continue says that a packet has arrived, so the flow is still in use.
func (f *Flow[Conn]) Continue() { f.lastUse.Store(time.Now().UnixNano()) }

func (f *Flow[Conn]) end() time.Time { return time.Unix(0, f.lastUse.Load()+f.timeout.Load()) }

// Get returns the flow with the given key. If there is none, the first function has to open the socket without waiting for
// anything. The second one processes a packet that has arrived, and returns the error if there is none because the socket
// has been closed or its deadline has passed. It is called again and again, but not at the same time.
func (f *Flows[Key, Conn]) Get(key Key, open func() (Conn, error), receive func(*Flow[Conn]) error) (*Flow[Conn], error) {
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
	created := &Flow[Conn]{Conn: conn}
	created.use(flowTimeout)
	f.active[key] = created
	go f.receive(key, created, receive)
	return created, nil
}

// Len returns the number of flows.
func (f *Flows[Key, Conn]) Len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.active)
}

// Close ends all flows.
func (f *Flows[Key, Conn]) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, flow := range f.active {
		flow.Conn.Close() // ends the method receive
	}
}

func (f *Flows[Key, Conn]) removeOldest() {
	var oldest *Flow[Conn]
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
func (f *Flows[Key, Conn]) receive(key Key, flow *Flow[Conn], receive func(*Flow[Conn]) error) {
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
