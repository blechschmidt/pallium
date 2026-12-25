package dhcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"

	"golang.org/x/net/ipv6"

	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
)

const (
	serverPort6, clientPort6 = 547, 546

	// The types of the messages. With an information request, a machine that has an address asks for other settings.
	informationRequest = 11
	reply              = 7

	// The options of a message, see RFC 8415 and RFC 3646.
	option6Client             = 1
	option6Server             = 2
	option6Addresses          = 3
	option6TemporaryAddresses = 4
	option6DNS                = 23
	option6Prefixes           = 25

	// headerLength6 is the length of the type and the transaction number.
	headerLength6 = 4
)

// allServers is the group to which clients send their messages.
var allServers = netip.MustParseAddr("ff02::1:2")

// server6 tells machines which DNS servers to use, unless they learn it from a router advertisement. It does not assign
// addresses.
type server6 struct {
	id   []byte
	dns  []netip.Addr
	conn *ipv6.PacketConn
}

func newServer6(link *network.Interface, conn net.PacketConn, dns []netip.Addr) (*server6, error) {
	s := &server6{serverID(link.HardwareAddr), dns, ipv6.NewPacketConn(conn)}
	return s, s.conn.JoinGroup(&net.Interface{Index: link.Index}, &net.UDPAddr{IP: allServers.AsSlice()})
}

// serverID returns the identifier of a server with the given hardware address.
func serverID(hardware net.HardwareAddr) []byte {
	return append([]byte{0, 3, 0, ethernet}, hardware...)
}

// serve answers the messages that arrive at the socket until the context is cancelled.
func (s *server6) serve(ctx context.Context) {
	buffer := make([]byte, maxMessage)
	for {
		size, _, from, err := s.conn.ReadFrom(buffer)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("cannot receive a DHCPv6 message", "error", err)
			relay.Pause(ctx)
			continue
		}
		client := from.(*net.UDPAddr).IP
		answer := s.answer(buffer[:size])
		if answer == nil || !client.IsLinkLocalUnicast() {
			continue
		}
		if _, err := s.conn.WriteTo(answer, nil, &net.UDPAddr{IP: client, Port: clientPort6}); err != nil {
			slog.Debug("cannot send a DHCPv6 message", "to", client, "error", err)
		}
	}
}

// answer returns the answer to a message. If there is none, it is nil.
func (s *server6) answer(message []byte) []byte {
	if len(message) < headerLength6 || message[0] != informationRequest {
		return nil
	}
	answer := append([]byte{reply}, message[1:headerLength6]...)
	for options := message[headerLength6:]; len(options) > 0; {
		if len(options) < 4 {
			return nil
		}
		code, length := binary.BigEndian.Uint16(options), int(binary.BigEndian.Uint16(options[2:]))
		if len(options) < 4+length {
			return nil
		}
		value := options[4:][:length]
		options = options[4+length:]
		switch code {
		case option6Client:
			answer = appendOption(answer, code, value)
		case option6Server:
			if !bytes.Equal(value, s.id) {
				return nil // The question is for another server.
			}
		case option6Addresses, option6TemporaryAddresses, option6Prefixes:
			return nil // These are not valid in such a message.
		}
	}
	answer = appendOption(answer, option6Server, s.id)
	var servers []byte
	for _, server := range s.dns {
		servers = append(servers, server.AsSlice()...)
	}
	if len(servers) > 0 {
		answer = appendOption(answer, option6DNS, servers)
	}
	return answer
}

func appendOption(message []byte, code uint16, value []byte) []byte {
	message = binary.BigEndian.AppendUint16(message, code)
	message = binary.BigEndian.AppendUint16(message, uint16(len(value)))
	return append(message, value...)
}
