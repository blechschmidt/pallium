package network

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/blechschmidt/pallium/internal/nft"
)

// HasListener says whether a program in the network namespace accepts packets or connections on a port of any address.
func HasListener(space Space, protocol nft.Protocol, port uint16) (bool, error) {
	var sockets []socket
	err := space.Do(func() (err error) {
		sockets, err = listSockets(protocol)
		return err
	})
	return slices.ContainsFunc(sockets, func(s socket) bool { return s.listens() && s.local.Port() == port }), err
}

// IsConnected says whether one of the processes is connected with another computer. Since servers can also use UDP without a
// connection, every UDP socket counts, unless it can only reach other programs in the network namespace.
func (r Relay) IsConnected() (bool, error) {
	pids, err := r.PIDs()
	if err != nil {
		return false, err
	}
	connections, err := r.socketsOf(pids, nft.TCP)
	if err != nil {
		return false, err
	}
	datagrams, err := r.socketsOf(pids, nft.UDP)
	return areConnected(connections, datagrams), err
}

func areConnected(connections, datagrams []socket) bool {
	reachesOthers := func(s socket) bool { return !s.local.Addr().IsLoopback() && !s.remote.Addr().IsLoopback() }
	return slices.ContainsFunc(datagrams, reachesOthers) ||
		slices.ContainsFunc(connections, func(s socket) bool { return !s.listens() && reachesOthers(s) })
}

// connections are those between the programs in a network namespace and other computers.
type connections struct {
	protocol nft.Protocol
	incoming []nft.Connection // opened by another computer
	outgoing []nft.Connection // opened by one of the programs
}

// listConnections returns the connections of the programs in the network namespace of the calling thread, for each protocol. With
// UDP, only sockets that a program has connected with another computer are known.
func listConnections() ([]connections, error) {
	var result []connections
	for _, protocol := range []nft.Protocol{nft.TCP, nft.UDP} {
		sockets, err := listSockets(protocol)
		if err != nil {
			return nil, err
		}
		result = append(result, classify(protocol, sockets))
	}
	return result, nil
}

// classify finds out who has opened the connections. Those of servers have the address of a socket that accepts connections.
func classify(protocol nft.Protocol, sockets []socket) connections {
	result := connections{protocol: protocol}
	servers := slices.DeleteFunc(slices.Clone(sockets), func(s socket) bool { return !s.listens() })
	isServer := func(local netip.AddrPort) bool {
		return slices.ContainsFunc(servers, func(s socket) bool {
			return s.local.Port() == local.Port() && (s.local.Addr().IsUnspecified() || s.local.Addr() == local.Addr())
		})
	}
	for _, socket := range sockets {
		if socket.listens() || socket.remote.Addr().IsLoopback() {
			continue
		}
		list := &result.outgoing
		if isServer(socket.local) {
			list = &result.incoming
		}
		*list = append(*list, nft.Connection{LocalPort: socket.local.Port(), Remote: socket.remote})
	}
	// The same computer can use the same port for connections with several local addresses.
	for _, list := range []*[]nft.Connection{&result.incoming, &result.outgoing} {
		slices.SortFunc(*list, func(a, b nft.Connection) int {
			return cmp.Or(cmp.Compare(a.LocalPort, b.LocalPort), a.Remote.Compare(b.Remote))
		})
		*list = slices.Compact(*list)
	}
	return result
}

// listeningPorts returns the local ports that accept connections.
func listeningPorts(sockets []socket) map[uint16]bool {
	ports := make(map[uint16]bool)
	for _, socket := range sockets {
		if socket.listens() {
			ports[socket.local.Port()] = true
		}
	}
	return ports
}

// socket is a socket of any program, or of one that has already ended.
type socket struct {
	local, remote netip.AddrPort
	// state is the state of a TCP connection, for example unix.BPF_TCP_ESTABLISHED.
	state uint8
	// unconfirmed is the number of bytes whose receipt the other side has not confirmed yet. The end of a stream counts as
	// one more.
	unconfirmed uint64
	// unread is the number of bytes that the program has not read yet. If the socket waits for connections, it is the number
	// of those that the program has not accepted yet.
	unread uint64
	// inode is the number by which /proc/<pid>/fd refers to the socket. It is zero if no process uses the socket any more.
	inode uint64
}

// listens says whether the socket is not connected with a certain other one.
func (s socket) listens() bool { return s.remote.Port() == 0 }

// listSockets returns the sockets in the network namespace of the calling thread that have a local port.
func listSockets(protocol nft.Protocol) ([]socket, error) {
	var sockets []socket
	for _, suffix := range []string{"", "6"} {
		file, err := os.Open("/proc/thread-self/net/" + protocol.String() + suffix)
		if errors.Is(err, fs.ErrNotExist) {
			continue // The kernel does not support IPv6.
		}
		if err != nil {
			return nil, err
		}
		found, err := parseSockets(file)
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("cannot read the list of sockets %s: %w", file.Name(), err)
		}
		sockets = append(sockets, found...)
	}
	return sockets, nil
}

// parseSockets reads a table like /proc/net/tcp. The kernel delivers it in pieces. If other sockets come or go in the
// meantime, it can list a socket twice. The result only contains the later line then, because it is newer.
func parseSockets(input io.Reader) ([]socket, error) {
	type identity struct {
		local, remote netip.AddrPort
		inode         uint64
	}
	var sockets []socket
	positions := make(map[identity]int)
	lines := bufio.NewScanner(input)
	lines.Scan() // titles
	for lines.Scan() {
		s, err := parseSocket(lines.Text())
		if err != nil {
			return nil, err
		}
		id := identity{s.local, s.remote, s.inode}
		if position, ok := positions[id]; ok {
			sockets[position] = s
			continue
		}
		positions[id] = len(sockets)
		sockets = append(sockets, s)
	}
	return sockets, lines.Err()
}

// parseSocket parses a line. Its first fields are the number of the line, the local and the remote address, the state, and
// the lengths of the queues for sending and receiving. The tenth one is the inode.
func parseSocket(line string) (s socket, _ error) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return s, fmt.Errorf("unexpected line %q", line)
	}
	var errs [6]error
	s.local, errs[0] = parseSocketAddress(fields[1])
	s.remote, errs[1] = parseSocketAddress(fields[2])
	state, err := strconv.ParseUint(fields[3], 16, 8)
	s.state, errs[2] = uint8(state), err
	sending, receiving, _ := strings.Cut(fields[4], ":")
	s.unconfirmed, errs[3] = strconv.ParseUint(sending, 16, 32)
	s.unread, errs[4] = strconv.ParseUint(receiving, 16, 32)
	s.inode, errs[5] = strconv.ParseUint(fields[9], 10, 64)
	return s, errors.Join(errs[:]...)
}

// parseSocketAddress parses an address such as 0100007F:0016. It consists of numbers with 32 bits, each of which the
// kernel has read in the byte order of the computer, although they are in that of the network.
func parseSocketAddress(text string) (netip.AddrPort, error) {
	host, port, _ := strings.Cut(text, ":")
	bytes, err := hex.DecodeString(host)
	number, portErr := strconv.ParseUint(port, 16, 16)
	if err := errors.Join(err, portErr); err != nil {
		return netip.AddrPort{}, err
	}
	for word := range slices.Chunk(bytes, 4) {
		if len(word) == 4 {
			binary.NativeEndian.PutUint32(word, binary.BigEndian.Uint32(word))
		}
	}
	address, ok := netip.AddrFromSlice(bytes)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("invalid address %q", text)
	}
	return netip.AddrPortFrom(address.Unmap(), uint16(number)), nil
}
