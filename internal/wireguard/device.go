// Package wireguard configures the network interfaces of the WireGuard implementation in the kernel, and reads the
// configuration files of the program wg-quick. Neither this program nor wg is necessary.
package wireguard

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"
)

// Key is a private, public or preshared key.
type Key [32]byte

// ParseKey parses the usual notation of a key. The error does not contain the key, because it can be a secret.
func ParseKey(text string) (Key, error) {
	content, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(content) != len(Key{}) {
		return Key{}, fmt.Errorf("the key does not consist of %d bytes in base64", len(Key{}))
	}
	return Key(content), nil
}

// Device contains the settings of a network interface.
type Device struct {
	PrivateKey Key
	// ListenPort is the UDP port of the interface. If it is zero, the kernel chooses one.
	ListenPort uint16
	// Mark is the mark of the packets that the interface sends to its peers.
	Mark  uint32
	Peers []Peer
}

// Peer is another computer that the interface exchanges packets with.
type Peer struct {
	PublicKey Key
	// PresharedKey is an additional secret. If it is zero, there is none.
	PresharedKey Key
	// Host is the name or the address of the peer in a configuration file, and Port its UDP port. If the host is empty, the
	// peer has to send the first packet.
	Host string
	Port uint16
	// Endpoint is the address and the port to which the kernel sends packets. It is not a part of a configuration file,
	// because somebody has to look up the name first.
	Endpoint netip.AddrPort
	// Keepalive is the number of seconds after which the interface sends an empty packet if there is nothing else to send. If
	// it is zero, the interface does not do so.
	Keepalive uint16
	// AllowedIPs contains the networks behind the peer.
	AllowedIPs []netip.Prefix
}

const (
	family  = "wireguard" // the name of the interface of the kernel
	version = 1
	// networksPerMessage limits the number of networks in a message, because the kernel limits the length of an attribute to
	// 64 KiB.
	networksPerMessage = 1000
)

// Configure applies the settings to a new WireGuard interface in the network namespace of the calling thread.
func (d Device) Configure(name string) error {
	if err := d.configure(name); err != nil {
		return fmt.Errorf("cannot configure the WireGuard interface %s: %w", name, err)
	}
	return nil
}

func (d Device) configure(name string) error {
	conn, err := netlink.Dial(unix.NETLINK_GENERIC, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	id, err := familyID(conn)
	if err != nil {
		return err
	}
	messages, err := d.messages(name)
	if err != nil {
		return err
	}
	for _, attributes := range messages {
		if _, err := execute(conn, id, netlink.Acknowledge, unix.WG_CMD_SET_DEVICE, version, attributes); err != nil {
			return err
		}
	}
	return nil
}

// familyID returns the number that identifies the interface of the kernel in messages.
func familyID(conn *netlink.Conn) (uint16, error) {
	request := netlink.NewAttributeEncoder()
	request.String(unix.CTRL_ATTR_FAMILY_NAME, family)
	attributes, err := request.Encode()
	if err != nil {
		return 0, err
	}
	answers, err := execute(conn, unix.GENL_ID_CTRL, 0, unix.CTRL_CMD_GETFAMILY, 1, attributes)
	if err != nil {
		return 0, err
	}
	for _, answer := range answers {
		if len(answer.Data) < unix.GENL_HDRLEN {
			continue
		}
		decoder, err := netlink.NewAttributeDecoder(answer.Data[unix.GENL_HDRLEN:])
		if err != nil {
			return 0, err
		}
		for decoder.Next() {
			if decoder.Type() == unix.CTRL_ATTR_FAMILY_ID {
				return decoder.Uint16(), nil
			}
		}
	}
	return 0, errors.New("the kernel has not sent the number of the interface for WireGuard")
}

// execute sends a request in the format of generic netlink and returns the answer. There has to be exactly one. If the
// command does not have any answer, this is the acknowledgement, which the flag requests.
func execute(conn *netlink.Conn, id uint16, flags netlink.HeaderFlags, command, version uint8, attributes []byte) ([]netlink.Message, error) {
	return conn.Execute(netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(id), Flags: netlink.Request | flags},
		Data:   append([]byte{command, version, 0, 0}, attributes...),
	})
}

// messages returns the attributes of the requests that apply the settings: one for the interface, and then at least one for
// each peer.
func (d Device) messages(name string) ([][]byte, error) {
	device := netlink.NewAttributeEncoder()
	device.String(unix.WGDEVICE_A_IFNAME, name)
	device.Bytes(unix.WGDEVICE_A_PRIVATE_KEY, d.PrivateKey[:])
	device.Uint16(unix.WGDEVICE_A_LISTEN_PORT, d.ListenPort)
	device.Uint32(unix.WGDEVICE_A_FWMARK, d.Mark)
	first, err := device.Encode()
	if err != nil {
		return nil, err
	}
	messages := [][]byte{first}
	for _, peer := range d.Peers {
		parts := slices.Collect(slices.Chunk(peer.AllowedIPs, networksPerMessage))
		if len(parts) == 0 {
			parts = [][]netip.Prefix{nil}
		}
		for _, networks := range parts {
			message := netlink.NewAttributeEncoder()
			message.String(unix.WGDEVICE_A_IFNAME, name)
			message.Nested(unix.WGDEVICE_A_PEERS, func(peers *netlink.AttributeEncoder) error {
				peers.Nested(0, func(attributes *netlink.AttributeEncoder) error {
					peer.encode(attributes, networks)
					return nil
				})
				return nil
			})
			encoded, err := message.Encode()
			if err != nil {
				return nil, err
			}
			messages = append(messages, encoded)
		}
	}
	return messages, nil
}

// encode encodes the settings of the peer with a part of its networks. The kernel adds them to those that the peer already
// has.
func (p Peer) encode(attributes *netlink.AttributeEncoder, networks []netip.Prefix) {
	attributes.Bytes(unix.WGPEER_A_PUBLIC_KEY, p.PublicKey[:])
	attributes.Bytes(unix.WGPEER_A_PRESHARED_KEY, p.PresharedKey[:])
	if p.Endpoint.IsValid() {
		attributes.Bytes(unix.WGPEER_A_ENDPOINT, socketAddress(p.Endpoint))
	}
	attributes.Uint16(unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, p.Keepalive)
	attributes.Nested(unix.WGPEER_A_ALLOWEDIPS, func(list *netlink.AttributeEncoder) error {
		for i, network := range networks {
			list.Nested(uint16(i), func(attributes *netlink.AttributeEncoder) error {
				attributes.Uint16(unix.WGALLOWEDIP_A_FAMILY, addressFamily(network.Addr()))
				attributes.Bytes(unix.WGALLOWEDIP_A_IPADDR, network.Addr().AsSlice())
				attributes.Uint8(unix.WGALLOWEDIP_A_CIDR_MASK, uint8(network.Bits()))
				return nil
			})
		}
		return nil
	})
}

func addressFamily(address netip.Addr) uint16 {
	if address.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// socketAddress returns an address in the format of the kernel: struct sockaddr_in or struct sockaddr_in6.
func socketAddress(endpoint netip.AddrPort) []byte {
	result := binary.BigEndian.AppendUint16(nlenc.Uint16Bytes(addressFamily(endpoint.Addr())), endpoint.Port())
	if endpoint.Addr().Is4() {
		return append(append(result, endpoint.Addr().AsSlice()...), make([]byte, 8)...)
	}
	const flow, scope = 4, 4 // the sizes of fields that remain zero
	return append(append(append(result, make([]byte, flow)...), endpoint.Addr().AsSlice()...), make([]byte, scope)...)
}
