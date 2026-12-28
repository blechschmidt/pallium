package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	port = 53
	// patience is the time after which the relay asks the next server as well.
	patience = 2 * time.Second
	// queryTimeout limits how long the relay waits for an answer. It can take several seconds, for example over Tor.
	queryTimeout = 15 * time.Second
	// connectTimeout limits how long a server has to accept a connection.
	connectTimeout = 10 * time.Second
	// connectionTimeout limits how long a connection can exist. Otherwise, one machine could occupy all of them forever.
	connectionTimeout = 2 * time.Minute
	// maxActive limits the number of queries, and that of connections, that exist at the same time. Further ones have to
	// wait.
	maxActive = 128
	// headerLength is the length of the part that all messages have in common.
	headerLength = 12
)

// forwarder passes queries on to DNS servers.
type forwarder struct {
	// space is the network from which the servers can be reached.
	space network.Space
	// servers contains the servers in the order in which they are asked.
	servers []netip.AddrPort
	// preferred is the index of the server that has helped last. It is asked first.
	preferred atomic.Int32
	// idle makes the forwarder ask the servers over TCP, unless it is nil. It contains connections for further queries.
	idle *idleConnections
	// mark is the mark of the packets to the servers, unless it is 0.
	mark int
}

// StartRelay answers the DNS queries of the computers at a link until the cleanup. It receives them at the given addresses
// of one end, and passes them on to servers that can be reached from there, but possibly not from these computers.
// Without a server, it asks the local one, as the C library does.
func StartRelay(end network.End, addresses []netip.Addr, servers []netip.AddrPort, cleanup *sysutil.Cleanup) error {
	if len(servers) == 0 {
		servers = Endpoints(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	}
	return startRelay(end, Endpoints(addresses...), &forwarder{space: end.Space, servers: servers}, cleanup)
}

// StartTCPRelay is like [StartRelay], but it asks the servers over TCP, and from another network. This makes it possible to
// use servers behind a proxy that does not support UDP. If this network keeps the routes through a link for some packets, see
// [network.Link.KeepRoutes], these include the queries. Otherwise, a VPN could not look up its server again after an
// interruption.
func StartTCPRelay(
	end network.End, addresses []netip.Addr, space network.Space, servers []netip.AddrPort, cleanup *sysutil.Cleanup,
) error {
	f := &forwarder{space: space, servers: servers, idle: &idleConnections{}, mark: network.BypassMark}
	cleanup.Add(f.idle.close)
	return startRelay(end, Endpoints(addresses...), f, cleanup)
}

// Endpoints returns the addresses of DNS servers together with their usual port.
func Endpoints(addresses ...netip.Addr) []netip.AddrPort {
	result := make([]netip.AddrPort, len(addresses))
	for i, address := range addresses {
		result[i] = netip.AddrPortFrom(address, port)
	}
	return result
}

func startRelay(end network.End, addresses []netip.AddrPort, f *forwarder, cleanup *sysutil.Cleanup) error {
	for _, address := range addresses {
		conn, err := end.ListenPacket("udp", address.String())
		if err != nil {
			return fmt.Errorf("cannot receive DNS queries: %w", err)
		}
		relay.Serve(conn, func(ctx context.Context) { f.serve(ctx, conn.(*net.UDPConn)) }, cleanup)
		listener, err := end.ListenTCP(address)
		if err != nil {
			return fmt.Errorf("cannot receive DNS queries: %w", err)
		}
		proxy := relay.Proxy{
			Listener: listener, Dial: f.connect, Limit: maxActive, Timeout: connectionTimeout, Log: slog.With("address", address),
		}
		relay.Serve(listener, proxy.Serve, cleanup)
	}
	return nil
}

// serve answers the queries that arrive at a socket until the context is cancelled.
func (f *forwarder) serve(ctx context.Context, conn *net.UDPConn) {
	var running sync.WaitGroup
	defer running.Wait()
	active := make(chan struct{}, maxActive)
	buffer := relay.TakeBuffer()
	defer relay.ReturnBuffer(buffer)
	for {
		size, client, err := conn.ReadFromUDPAddrPort(buffer)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("cannot receive a DNS query", "error", err)
			relay.Pause(ctx)
			continue
		}
		query := slices.Clone(buffer[:size])
		if size < headerLength || isAnswer(query) {
			continue
		}
		select {
		case active <- struct{}{}:
		case <-ctx.Done():
			return
		}
		running.Go(func() {
			defer func() { <-active }()
			answer, err := f.exchange(ctx, query, &running)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				slog.Debug("cannot answer a DNS query", "error", err)
				if answer, err = failure(query); err != nil {
					return
				}
			}
			if err := relay.Send(conn, answer, client); err != nil {
				slog.Debug("cannot send the answer to a DNS query", "error", err)
			}
		})
	}
}

// exchange returns the first useful answer of a server. It asks the next one if the others fail, cannot help or do not
// answer soon. Its goroutines belong to the given group.
func (f *forwarder) exchange(ctx context.Context, query []byte, running *sync.WaitGroup) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	type result struct {
		index  int
		answer []byte
		err    error
	}
	results := make(chan result, len(f.servers))
	var refusal []byte
	var errs []error
	next := time.NewTimer(0)
	defer next.Stop()
	order := f.order()
	for asked := 0; ; {
		select {
		case <-next.C:
			if asked == len(order) {
				continue
			}
			index := order[asked]
			asked++
			running.Go(func() {
				answer, err := f.ask(ctx, f.servers[index], query)
				results <- result{index, answer, err}
			})
			next.Reset(patience)
		case result := <-results:
			if result.err == nil && !isRefusal(result.answer) {
				f.preferred.Store(int32(result.index))
				return result.answer, nil
			}
			if refusal == nil {
				refusal = result.answer
			}
			errs = append(errs, result.err)
			switch {
			case len(errs) < asked: // The others can still answer.
			case asked < len(order):
				next.Reset(0)
			case refusal != nil:
				return refusal, nil
			default:
				return nil, errors.Join(errs...)
			}
		}
	}
}

// order returns the indexes of the servers in the order in which they shall be asked.
func (f *forwarder) order() []int {
	first := int(f.preferred.Load())
	order := []int{first}
	for i := range f.servers {
		if i != first {
			order = append(order, i)
		}
	}
	return order
}

// ask sends a query to a server and returns the answer.
func (f *forwarder) ask(ctx context.Context, server netip.AddrPort, query []byte) ([]byte, error) {
	if f.idle != nil {
		return f.askOverTCP(ctx, server, query)
	}
	// Each query has a socket of its own, because it is harder to forge an answer to a random port.
	conn, err := f.dial(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	var answer []byte
	for answer == nil {
		var readErr error
		err := relay.Receive(conn.(*net.UDPConn), func(fd int, buffer []byte) bool {
			size, err := unix.Read(fd, buffer)
			if err == unix.EAGAIN {
				return false
			}
			readErr = os.NewSyscallError("read", err)
			if err == nil && isAnswerTo(buffer[:size], query) {
				answer = slices.Clone(buffer[:size])
			}
			return true
		})
		if err := errors.Join(err, readErr); err != nil {
			return nil, fmt.Errorf("the DNS server %s has not answered: %w", server, err)
		}
	}
	return answer, nil
}

// connect opens a connection to the first server that accepts one.
func (f *forwarder) connect(ctx context.Context) (*net.TCPConn, error) {
	var errs []error
	for _, index := range f.order() {
		conn, err := f.dial(ctx, "tcp", f.servers[index])
		if err == nil {
			f.preferred.Store(int32(index))
			return conn.(*net.TCPConn), nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func (f *forwarder) dial(ctx context.Context, protocol string, server netip.AddrPort) (conn net.Conn, err error) {
	dialer := net.Dialer{Timeout: connectTimeout}
	if f.mark != 0 {
		dialer.Control = func(_, _ string, socket syscall.RawConn) error {
			var optionErr error
			err := socket.Control(func(fd uintptr) { optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, f.mark) })
			return errors.Join(err, os.NewSyscallError("setsockopt", optionErr))
		}
	}
	err = f.space.Do(func() error {
		// This creates the socket on the current thread, because the address does not contain a name.
		conn, err = dialer.DialContext(ctx, protocol, server.String())
		return err
	})
	return conn, err
}

// isAnswerTo says whether a message is the answer to a query.
func isAnswerTo(message, query []byte) bool {
	return len(message) >= headerLength && [2]byte(message) == [2]byte(query) && isAnswer(message)
}

// isAnswer says whether a message is an answer, and not a query.
func isAnswer(message []byte) bool { return message[2]&0x80 != 0 }

// isRefusal says whether an answer only says that the server cannot help. Another one may know more, so the C library asks
// it in the same cases.
func isRefusal(answer []byte) bool {
	switch dnsmessage.RCode(answer[3] & 0xf) {
	case dnsmessage.RCodeServerFailure, dnsmessage.RCodeNotImplemented, dnsmessage.RCodeRefused:
		return true
	}
	return false
}

// failure returns the answer that says that the server has a problem.
func failure(query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return nil, err
	}
	answer := dnsmessage.Message{Header: dnsmessage.Header{
		ID: header.ID, Response: true, OpCode: header.OpCode, RecursionDesired: header.RecursionDesired,
		RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure,
	}, Questions: questions}
	return answer.Pack()
}
