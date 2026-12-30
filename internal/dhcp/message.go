package dhcp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"
)

// messageType says what a DHCP message means.
type messageType byte

const (
	discover    messageType = 1 // Which addresses are available?
	offer       messageType = 2
	request     messageType = 3 // The client wants to use an address, or to continue to use it.
	decline     messageType = 4 // Another machine already uses the address.
	acknowledge messageType = 5
	refuse      messageType = 6
	release     messageType = 7 // The client does not need its address any more.
	inform      messageType = 8 // The client has an address, but needs the other settings.
)

// The options of a message, see RFC 2132.
const (
	optionPadding       = 0
	optionSubnetMask    = 1
	optionRouter        = 3
	optionDNS           = 6
	optionBroadcast     = 28
	optionRequested     = 50
	optionLeaseTime     = 51
	optionMessageType   = 53
	optionServer        = 54
	optionRenewalTime   = 58
	optionRebindingTime = 59
	optionClient        = 61
	optionEnd           = 255
)

const (
	// headerLength is the length of a message without its options.
	headerLength = 240
	// minLength is the length of the shortest answer. Some programs ignore shorter ones, which BOOTP did not permit.
	minLength = 300

	opRequest, opReply  = 1, 2
	ethernet            = 1 // type of the hardware address
	hardwareLength      = 6
	broadcastFlag       = 0x80 // in the first byte of the flags
	maxOption           = 255  // length
	addressLength       = 4
	transactionPosition = 4
	flagsPosition       = 10
	currentPosition     = 12
	assignedPosition    = 16
	relayPosition       = 24
	hardwarePosition    = 28
	cookiePosition      = 236
)

// cookie precedes the options of every message.
var cookie = [4]byte{99, 130, 83, 99}

// clientMessage is a message from a client.
type clientMessage struct {
	kind messageType
	// transaction is a random number, by which the client recognizes the answer.
	transaction [4]byte
	flags       [2]byte
	hardware    net.HardwareAddr
	// current is the address that the client already uses, or else 0.0.0.0.
	current netip.Addr
	// requested is the address that the client would like to have. It is invalid if there is none.
	requested netip.Addr
	// server is the server whose offer the client accepts or whose address it returns. It is invalid if there is none.
	server netip.Addr
	// identifier distinguishes the client from others. If it is empty, the hardware address does.
	identifier []byte
}

var (
	errNoRequest = errors.New("this is not a DHCP message of an Ethernet client in the same network")
	errTruncated = errors.New("the DHCP message is incomplete")
	errOption    = errors.New("the DHCP message contains an option with a wrong length")
)

// parseClientMessage reads a message. The result does not refer to the data.
func parseClientMessage(data []byte) (clientMessage, error) {
	if len(data) < headerLength {
		return clientMessage{}, errTruncated
	}
	relay := addressAt(data, relayPosition)
	if data[0] != opRequest || data[1] != ethernet || data[2] != hardwareLength || !relay.IsUnspecified() ||
		[4]byte(data[cookiePosition:]) != cookie {
		return clientMessage{}, errNoRequest
	}
	m := clientMessage{
		transaction: [4]byte(data[transactionPosition:]), flags: [2]byte(data[flagsPosition:]),
		hardware: slices.Clone(data[hardwarePosition:][:hardwareLength]), current: addressAt(data, currentPosition),
	}
	options, err := parseOptions(data[headerLength:])
	if err != nil {
		return clientMessage{}, err
	}
	kind := options[optionMessageType]
	if len(kind) != 1 { // It is a message of the older protocol BOOTP if there is no such option.
		return clientMessage{}, errOption
	}
	m.kind, m.identifier = messageType(kind[0]), options[optionClient]
	for code, field := range map[byte]*netip.Addr{optionRequested: &m.requested, optionServer: &m.server} {
		if value, ok := options[code]; ok {
			if len(value) != addressLength {
				return clientMessage{}, errOption
			}
			*field = addressAt(value, 0)
		}
	}
	return m, nil
}

func addressAt(data []byte, position int) netip.Addr {
	return netip.AddrFrom4([4]byte(data[position:]))
}

// parseOptions returns copies of all options. The parts of a long one belong together (RFC 3396).
func parseOptions(data []byte) (map[byte][]byte, error) {
	options := make(map[byte][]byte)
	for len(data) > 0 && data[0] != optionEnd {
		if data[0] == optionPadding {
			data = data[1:]
			continue
		}
		if len(data) < 2 || len(data) < 2+int(data[1]) {
			return nil, errTruncated
		}
		end := 2 + int(data[1])
		options[data[0]] = append(options[data[0]], data[2:end]...)
		data = data[end:]
	}
	return options, nil
}

// client returns what identifies the sender of the message.
func (m clientMessage) client() string {
	if len(m.identifier) > 0 {
		return "identifier " + string(m.identifier)
	}
	return "hardware address " + string(m.hardware)
}

// wantsBroadcast says whether the client can only receive packets that are for everybody, as long as it has no address.
func (m clientMessage) wantsBroadcast() bool { return m.flags[0]&broadcastFlag != 0 }

// serverMessage is an answer. Add the options in the order in which they shall appear.
type serverMessage struct{ data []byte }

// newServerMessage returns an answer of the given type to a message. The server is the sender.
func newServerMessage(to clientMessage, kind messageType, server netip.Addr) *serverMessage {
	data := make([]byte, headerLength, minLength)
	data[0], data[1], data[2] = opReply, ethernet, hardwareLength
	copy(data[transactionPosition:], to.transaction[:])
	copy(data[flagsPosition:], to.flags[:])
	copy(data[hardwarePosition:], to.hardware)
	copy(data[cookiePosition:], cookie[:])
	m := &serverMessage{data}
	m.add(optionMessageType, []byte{byte(kind)})
	m.addAddresses(optionServer, server)
	m.add(optionClient, to.identifier) // RFC 6842
	return m
}

func (m *serverMessage) setAddress(position int, address netip.Addr) {
	copy(m.data[position:], address.AsSlice())
}

// add adds an option, unless it is empty.
func (m *serverMessage) add(code byte, value []byte) {
	for len(value) > 0 {
		part := value[:min(len(value), maxOption)]
		m.data = append(append(m.data, code, byte(len(part))), part...)
		value = value[len(part):]
	}
}

func (m *serverMessage) addAddresses(code byte, addresses ...netip.Addr) {
	var value []byte
	for _, address := range addresses {
		value = append(value, address.AsSlice()...)
	}
	m.add(code, value)
}

func (m *serverMessage) addDuration(code byte, duration time.Duration) {
	m.add(code, binary.BigEndian.AppendUint32(nil, uint32(duration/time.Second)))
}

// bytes returns the complete message.
func (m *serverMessage) bytes() []byte {
	data := append(m.data, optionEnd)
	return append(data, make([]byte, max(0, minLength-len(data)))...)
}
