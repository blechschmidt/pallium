package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	testNetwork = netip.MustParsePrefix("10.112.108.0/28")
	start       = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

// lan is the network of the server in a test. It contains the machines that use an address, whether they have a lease or
// not.
type lan struct {
	users map[netip.Addr]net.HardwareAddr
	// asked and set contain the addresses for which the server has used the functions.
	asked, set []netip.Addr
	err        error
}

func (l *lan) FindNeighbor(address netip.Addr, _ time.Duration) (net.HardwareAddr, error) {
	l.asked = append(l.asked, address)
	return l.users[address], l.err
}

func (l *lan) SetNeighbor(address netip.Addr, _ net.HardwareAddr) error {
	l.set = append(l.set, address)
	return l.err
}

func newTestServer() (*server4, *lan) {
	l := &lan{users: make(map[netip.Addr]net.HardwareAddr)}
	return newServer4(testNetwork, []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")}, l), l
}

// testMessage describes a message of a client.
type testMessage struct {
	kind                       messageType
	machine                    byte // number of the client
	identifier                 string
	current, requested, server string
	broadcast                  bool
}

func hardwareOf(machine byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, machine} }

func (m testMessage) bytes() []byte {
	data := make([]byte, headerLength)
	data[0], data[1], data[2] = opRequest, ethernet, hardwareLength
	copy(data[transactionPosition:], "\x01\x02\x03\x04")
	if m.broadcast {
		data[flagsPosition] = broadcastFlag
	}
	copy(data[hardwarePosition:], hardwareOf(m.machine))
	copy(data[cookiePosition:], cookie[:])
	data = append(data, optionPadding, optionMessageType, 1, byte(m.kind))
	address := func(text string) []byte { return netip.MustParseAddr(text).AsSlice() }
	if m.current != "" {
		copy(data[currentPosition:], address(m.current))
	}
	if m.identifier != "" {
		data = append(append(data, optionClient, byte(len(m.identifier))), m.identifier...)
	}
	if m.requested != "" {
		data = append(append(data, optionRequested, 4), address(m.requested)...)
	}
	if m.server != "" {
		data = append(append(data, optionServer, 4), address(m.server)...)
	}
	return append(data, 55, 3, 1, 3, 6, optionEnd, 0, 0)
}

// exchange sends a message and describes the answer, such as "2 10.112.108.3 to 255.255.255.255": its type, the assigned
// address and the destination. If there is no answer, the result is empty.
func exchange(t *testing.T, s *server4, m testMessage, now time.Time) string {
	t.Helper()
	answer, to, err := s.handle(m.bytes(), now)
	if err != nil {
		t.Fatal(err)
	}
	if answer == nil {
		return ""
	}
	options, err := parseOptions(answer[headerLength:])
	if err != nil {
		t.Fatal(err)
	}
	if answer[0] != opReply || string(answer[transactionPosition:][:4]) != "\x01\x02\x03\x04" ||
		!bytes.Equal(answer[hardwarePosition:][:hardwareLength], hardwareOf(m.machine)) || [4]byte(answer[cookiePosition:]) != cookie ||
		answer[flagsPosition]&broadcastFlag != 0 != m.broadcast || string(options[optionClient]) != m.identifier ||
		!slices.Equal(options[optionServer], []byte{10, 112, 108, 1}) || len(options[optionMessageType]) != 1 {
		t.Errorf("The answer does not belong to the message: %x", answer)
	}
	current := netip.IPv4Unspecified()
	if m.current != "" && options[optionMessageType][0] != byte(refuse) {
		current = netip.MustParseAddr(m.current)
	}
	if got := addressAt(answer, currentPosition); got != current {
		t.Errorf("The answer contains the current address %v instead of %v.", got, current)
	}
	return fmt.Sprintf("%d %v to %v", options[optionMessageType][0], addressAt(answer, assignedPosition), to)
}

func expect(t *testing.T, got, want any) {
	t.Helper()
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// addressOf returns the address in a description of an answer.
func addressOf(t *testing.T, description string) string {
	t.Helper()
	fields := strings.Fields(description)
	if len(fields) != 4 {
		t.Fatalf("got the answer %q instead of an address", description)
	}
	return fields[1]
}

// connect gives an address to a machine as usual and returns it.
func connect(t *testing.T, s *server4, machine byte, now time.Time) string {
	t.Helper()
	address := addressOf(t, exchange(t, s, testMessage{kind: discover, machine: machine}, now))
	expect(t, exchange(t, s, testMessage{kind: request, machine: machine, requested: address, server: "10.112.108.1"}, now),
		"5 "+address+" to "+address)
	return address
}

func TestExchange(t *testing.T) {
	s, l := newTestServer()
	offered := exchange(t, s, testMessage{kind: discover, machine: 1}, start)
	address := addressOf(t, offered)
	expect(t, offered, "2 "+address+" to "+address)
	expect(t, fmt.Sprint(l.asked, l.set), "["+address+"] ["+address+"]")

	m := testMessage{kind: request, machine: 1, requested: address, server: "10.112.108.1"}
	answer, _, _ := s.handle(m.bytes(), start)
	if len(answer) != minLength {
		t.Errorf("The answer has %d bytes.", len(answer))
	}
	options, _ := parseOptions(answer[headerLength:])
	for code, want := range map[byte]string{
		optionMessageType: "05", optionServer: "0a706c01", optionLeaseTime: "0000a8c0", optionRenewalTime: "00005460",
		optionRebindingTime: "000093a8", optionSubnetMask: "fffffff0", optionBroadcast: "0a706c0f",
		optionRouter: "0a706c01", optionDNS: "c0000235c0000236",
	} {
		expect(t, fmt.Sprintf("option %d: %x", code, options[code]), fmt.Sprintf("option %d: %s", code, want))
	}
	if len(options) != 9 {
		t.Errorf("got the options %v", options)
	}
	if len(l.asked) != 1 {
		t.Errorf("The server has looked for the users of the addresses %v.", l.asked)
	}
	// The client extends the lease. It already uses the address.
	l.set = nil
	expect(t, exchange(t, s, testMessage{kind: request, machine: 1, current: address}, start.Add(leaseTime/2)), "5 "+address+" to "+address)
	if len(l.set) != 0 {
		t.Error("The server has set a hardware address although the client answers itself.")
	}
	if got, want := s.leases.used[netip.MustParseAddr(address)].end, start.Add(leaseTime*3/2); got != want {
		t.Errorf("The lease ends at %v instead of %v.", got, want)
	}
}

// TestDestination checks where the server sends its offers.
func TestDestination(t *testing.T) {
	s, l := newTestServer()
	address := addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 1}, start))
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 1, broadcast: true}, start), "2 "+address+" to 255.255.255.255")
	l.err = errors.New("not permitted")
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 1}, start), "2 "+address+" to 255.255.255.255")
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 2, requested: "10.112.108.5"}, start), "2 10.112.108.5 to 255.255.255.255")
}

// TestSameAddress checks that a machine keeps its address, even in another session.
func TestSameAddress(t *testing.T) {
	s, _ := newTestServer()
	addresses := make(map[string]byte)
	for machine := range byte(4) {
		address := connect(t, s, machine, start)
		addresses[address] = machine
		expect(t, connect(t, s, machine, start.Add(100*leaseTime)), address)
		// It wants another address now, but does not get it because of the former lease.
		m := testMessage{kind: discover, machine: machine, requested: "10.112.108.14"}
		if address != "10.112.108.14" {
			expect(t, addressOf(t, exchange(t, s, m, start)), address)
		}
	}
	if len(addresses) != 4 {
		t.Errorf("Several machines have got the same address: %v", addresses)
	}
	for address, machine := range addresses {
		s, _ := newTestServer() // The machine is the first one in the other session.
		expect(t, connect(t, s, machine, start), address)
	}
}

// TestChangedAddress checks that a machine only has its last address.
func TestChangedAddress(t *testing.T) {
	s, _ := newTestServer()
	for _, address := range []string{"10.112.108.7", "10.112.108.8"} {
		expect(t, exchange(t, s, testMessage{kind: request, machine: 1, requested: address}, start), "5 "+address+" to "+address)
	}
	expect(t, exchange(t, s, testMessage{kind: request, machine: 2, requested: "10.112.108.7"}, start), "5 10.112.108.7 to 10.112.108.7")
	expect(t, exchange(t, s, testMessage{kind: request, machine: 2, requested: "10.112.108.8"}, start), "6 0.0.0.0 to 255.255.255.255")
}

func TestIdentifiers(t *testing.T) {
	s, _ := newTestServer()
	// Two programs of a machine can want different addresses, and a program can use several hardware addresses.
	first := addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 1, identifier: "first"}, start))
	second := addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 1, identifier: "second"}, start))
	third := addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 1}, start))
	if first == second || first == third || second == third {
		t.Errorf("got the addresses %s, %s and %s", first, second, third)
	}
	expect(t, addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 2, identifier: "first"}, start)), first)
}

// TestRequestedAddress checks what happens if a machine wants a certain address, for example that of the last session.
func TestRequestedAddress(t *testing.T) {
	// It is in use, or it belongs to the server, to the host or to another network.
	for _, address := range []string{
		"10.112.108.7", "10.112.108.8", "10.112.108.9", "10.112.108.0", "10.112.108.1", "10.112.108.2", "10.112.108.15",
		"10.112.108.16", "192.168.1.3", "0.0.0.0", "255.255.255.255",
	} {
		s, _ := newTestServer()
		expect(t, exchange(t, s, testMessage{kind: discover, machine: 1, requested: "10.112.108.7"}, start), "2 10.112.108.7 to 10.112.108.7")
		expect(t, exchange(t, s, testMessage{kind: request, machine: 2, requested: "10.112.108.8"}, start), "5 10.112.108.8 to 10.112.108.8")
		expect(t, exchange(t, s, testMessage{kind: request, machine: 3, current: "10.112.108.9"}, start), "5 10.112.108.9 to 10.112.108.9")

		const refused = "6 0.0.0.0 to 255.255.255.255"
		expect(t, exchange(t, s, testMessage{kind: request, machine: 4, requested: address}, start), refused)
		expect(t, exchange(t, s, testMessage{kind: request, machine: 4, current: address}, start), refused)
		got := netip.MustParseAddr(addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 4, requested: address}, start)))
		if got == netip.MustParseAddr(address) || got.Less(s.leases.first) || s.leases.last.Less(got) {
			t.Errorf("The machine has got the address %v instead of %s.", got, address)
		}
	}
}

// TestRefusal checks that a refusal does not contain any settings.
func TestRefusal(t *testing.T) {
	s, _ := newTestServer()
	answer, _, err := s.handle(testMessage{kind: request, machine: 1, requested: "192.168.1.3"}.bytes(), start)
	if err != nil {
		t.Fatal(err)
	}
	if options, _ := parseOptions(answer[headerLength:]); len(options) != 2 {
		t.Errorf("got the options %v", options)
	}
}

func TestOtherServer(t *testing.T) {
	s, _ := newTestServer()
	address := addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 1, requested: "10.112.108.7"}, start))
	expect(t, address, "10.112.108.7")
	expect(t, addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 2, requested: address}, start)) == address, false)
	// The client accepts the offer of another server, so the address is available.
	for _, kind := range []messageType{request, decline, release, inform, discover} {
		expect(t, exchange(t, s, testMessage{kind: kind, machine: 1, requested: "192.168.1.3", server: "192.168.1.1"}, start), "")
	}
	expect(t, exchange(t, s, testMessage{kind: request, machine: 3, requested: address}, start), "5 "+address+" to "+address)
}

// TestUnknownUser checks that nobody gets an address that a machine uses without a lease, for example because it has got
// the lease in an earlier session.
func TestUnknownUser(t *testing.T) {
	s, l := newTestServer()
	address := func(last byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 112, 108, last}) }
	for last := byte(3); last < 14; last++ {
		l.users[address(last)] = hardwareOf(100 + last)
	}
	expect(t, exchange(t, s, testMessage{kind: request, machine: 1, requested: "10.112.108.5"}, start), "6 0.0.0.0 to 255.255.255.255")
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 1, requested: "10.112.108.5"}, start), "2 10.112.108.14 to 10.112.108.14")
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 2, requested: "10.112.108.5"}, start), "")
	l.asked = nil
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 2, requested: "10.112.108.5"}, start), "")
	if len(l.asked) != 0 {
		t.Errorf("The server has asked again for the addresses %v.", l.asked)
	}
	// The machine that uses an address can continue to do so, whether it extends its lease or asks for a new one.
	expect(t, exchange(t, s, testMessage{kind: request, machine: 105, current: "10.112.108.5"}, start), "5 10.112.108.5 to 10.112.108.5")
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 107, requested: "10.112.108.7"}, start), "2 10.112.108.7 to 10.112.108.7")
	// If the server cannot find out who uses an address, it assumes that nobody does.
	l.err = errors.New("not permitted")
	expect(t, exchange(t, s, testMessage{kind: request, machine: 2, current: "10.112.108.6"}, start.Add(blockTime+1)), "5 10.112.108.6 to 10.112.108.6")
}

func TestDecline(t *testing.T) {
	s, _ := newTestServer()
	address := connect(t, s, 1, start)
	other := testMessage{kind: decline, machine: 2, requested: address, server: "10.112.108.1"}
	expect(t, exchange(t, s, other, start), "") // This machine cannot know anything about the address.
	expect(t, connect(t, s, 1, start), address)
	expect(t, exchange(t, s, testMessage{kind: decline, machine: 1, requested: address, server: "10.112.108.1"}, start), "")
	if connect(t, s, 1, start) == address || connect(t, s, 2, start) == address {
		t.Error("A machine has got the address again.")
	}
	expect(t, exchange(t, s, testMessage{kind: request, machine: 3, requested: address}, start.Add(blockTime-1)), "6 0.0.0.0 to 255.255.255.255")
	expect(t, exchange(t, s, testMessage{kind: request, machine: 3, requested: address}, start.Add(blockTime)), "5 "+address+" to "+address)
}

// TestForeignDecline checks that a machine keeps its address if another one declines it on its behalf.
func TestForeignDecline(t *testing.T) {
	const refused = "6 0.0.0.0 to 255.255.255.255"
	s, _ := newTestServer()
	address := connect(t, s, 1, start)
	expect(t, exchange(t, s, testMessage{kind: decline, machine: 1, requested: address, server: "10.112.108.1"}, start), "")
	expect(t, exchange(t, s, testMessage{kind: request, machine: 2, current: address}, start), refused)
	expect(t, exchange(t, s, testMessage{kind: request, machine: 1, current: address}, start), "5 "+address+" to "+address)
	expect(t, exchange(t, s, testMessage{kind: request, machine: 2, requested: address}, start.Add(blockTime)), refused)
	expect(t, connect(t, s, 1, start.Add(blockTime)), address)
}

// TestProbes checks that a machine that asks for one address after the other does not keep the server busy.
func TestProbes(t *testing.T) {
	s, l := newTestServer()
	addresses := []string{"10.112.108.7", "10.112.108.8"}
	l.users[netip.MustParseAddr(addresses[1])] = hardwareOf(1)
	var want []netip.Addr
	for _, probed := range []time.Time{start, start.Add(probeInterval)} {
		for i := range 10 {
			for _, address := range addresses {
				now := probed.Add(time.Duration(i) * probeInterval / 10)
				expect(t, exchange(t, s, testMessage{kind: request, machine: 1, requested: address}, now), "5 "+address+" to "+address)
			}
		}
		want = append(want, netip.MustParseAddr(addresses[0]), netip.MustParseAddr(addresses[1]))
		if !slices.Equal(l.asked, want) {
			t.Errorf("The server has asked for the addresses %v, want %v.", l.asked, want)
		}
	}
}

func TestInform(t *testing.T) {
	s, l := newTestServer()
	for address, answered := range map[string]bool{
		"10.112.108.2": true, "10.112.108.14": true, "10.112.108.1": false, "10.112.108.0": false, "10.112.108.15": false,
		"192.168.1.3": false, "0.0.0.0": false, "255.255.255.255": false,
	} {
		answer, to, err := s.handle(testMessage{kind: inform, machine: 1, current: address}.bytes(), start)
		if err != nil || (answer != nil) != answered {
			t.Errorf("%s: got the answer %x and the error %v", address, answer, err)
		}
		if answer == nil {
			continue
		}
		options, _ := parseOptions(answer[headerLength:])
		if to.String() != address || addressAt(answer, currentPosition) != to || !addressAt(answer, assignedPosition).IsUnspecified() ||
			options[optionMessageType][0] != byte(acknowledge) || options[optionLeaseTime] != nil || len(options[optionDNS]) != 8 {
			t.Errorf("got the options %v for %v", options, to)
		}
	}
	if len(s.leases.used)+len(l.asked)+len(l.set) != 0 {
		t.Errorf("There are leases: %v", s.leases.used)
	}
}

// TestManyMachines checks what happens if there are more machines than addresses.
func TestManyMachines(t *testing.T) {
	var messages bytes.Buffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&messages, nil)))
	s, _ := newTestServer()
	addresses := make(map[string]byte)
	for machine := range byte(12) {
		addresses[connect(t, s, machine, start.Add(time.Duration(machine)*time.Minute))] = machine
	}
	if len(addresses) != 12 || addresses["10.112.108.2"]+addresses["10.112.108.15"] != 0 {
		t.Errorf("The machines have got the addresses %v.", addresses)
	}
	now := start.Add(time.Hour)
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 20}, now), "")
	// The others can still use their addresses.
	for address, machine := range addresses {
		expect(t, exchange(t, s, testMessage{kind: discover, machine: machine}, now), "2 "+address+" to "+address)
	}
	// A machine that ends can make its address available immediately.
	expect(t, exchange(t, s, testMessage{kind: release, machine: 5, server: "10.112.108.1"}, now), "")
	expect(t, int(addresses[connect(t, s, 20, now)]), 5)
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 5}, now), "")
	// Otherwise, the machine that has not renewed its lease for the longest time loses its address.
	now = start.Add(2 * leaseTime)
	expect(t, int(addresses[connect(t, s, 21, now)]), 0)
	expect(t, int(addresses[connect(t, s, 22, now)]), 1)
	// An offer does not remain valid for long if the machine does not accept it.
	later := now.Add(offerTime)
	expect(t, int(addresses[addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 23}, now))]), 2)
	expect(t, int(addresses[addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 24}, now))]), 3)
	if len(s.leases.used) != 12 {
		t.Errorf("There are %d leases.", len(s.leases.used))
	}
	for machine := byte(30); machine < 38; machine++ {
		connect(t, s, machine, now)
	}
	expect(t, exchange(t, s, testMessage{kind: discover, machine: 40}, later.Add(-1)), "")
	expect(t, int(addresses[addressOf(t, exchange(t, s, testMessage{kind: discover, machine: 40}, later))])/2, 1)
	if warnings := strings.Count(messages.String(), "too many machines"); warnings != 1 {
		t.Errorf("There are %d warnings:\n%s", warnings, &messages)
	}
}

func TestInvalidMessages(t *testing.T) {
	valid := testMessage{kind: discover, machine: 1}.bytes()
	change := func(position int, value byte) []byte {
		data := bytes.Clone(valid)
		data[position] = value
		return data
	}
	for name, test := range map[string]struct {
		data []byte
		want error
	}{
		"empty":                     {nil, errTruncated},
		"incomplete header":         {valid[:headerLength-1], errTruncated},
		"answer":                    {change(0, opReply), errNoRequest},
		"other kind of network":     {change(1, 6), errNoRequest},
		"long hardware address":     {change(2, 16), errNoRequest},
		"relay":                     {change(relayPosition, 10), errNoRequest},
		"no cookie":                 {change(cookiePosition, 0), errNoRequest},
		"no options":                {valid[:headerLength], errOption},
		"BOOTP":                     {append(bytes.Clone(valid[:headerLength]), optionEnd), errOption},
		"option without a length":   {append(bytes.Clone(valid[:headerLength]), optionMessageType), errTruncated},
		"incomplete option":         {append(bytes.Clone(valid[:headerLength]), optionMessageType, 1), errTruncated},
		"long type":                 {append(bytes.Clone(valid[:headerLength]), optionMessageType, 2, 1, 1), errOption},
		"incomplete address":        {append(bytes.Clone(valid[:headerLength]), optionMessageType, 1, 1, optionServer, 3, 1, 2, 3), errOption},
		"requested address of IPv6": {append(append(bytes.Clone(valid[:headerLength]), optionMessageType, 1, 1, optionRequested, 16), make([]byte, 16)...), errOption},
	} {
		s, _ := newTestServer()
		answer, _, err := s.handle(test.data, start)
		if answer != nil || !errors.Is(err, test.want) {
			t.Errorf("%s: got the answer %x and the error %v, want %v", name, answer, err, test.want)
		}
	}
	// A message of an unknown type does not get an answer.
	s, _ := newTestServer()
	for _, kind := range []messageType{0, offer, acknowledge, refuse, 9, 255} {
		expect(t, exchange(t, s, testMessage{kind: kind, machine: 1}, start), "")
	}
}

// TestLongOptions checks that the parts of a long option belong together.
func TestLongOptions(t *testing.T) {
	long := strings.Repeat("0123456789", 60)
	message := newServerMessage(clientMessage{}, offer, netip.MustParseAddr("10.0.0.1"))
	message.add(optionClient, []byte(long))
	data := message.bytes()
	options, err := parseOptions(data[headerLength:])
	if err != nil || string(options[optionClient]) != long {
		t.Errorf("got %q (%v)", options[optionClient], err)
	}
	if binary.BigEndian.Uint16(data[len(data)-2:]) == 0 || data[len(data)-1] != optionEnd {
		t.Error("The message contains unnecessary padding.")
	}
}

func FuzzHandle(f *testing.F) {
	for kind := range messageType(10) {
		f.Add(testMessage{kind: kind, machine: 1, identifier: "me", current: "10.112.108.5", requested: "10.112.108.6", server: "10.112.108.1"}.bytes())
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s, _ := newTestServer()
		original := bytes.Clone(data)
		answer, to, err := s.handle(data, start)
		if !bytes.Equal(data, original) {
			t.Error("The server has changed the message.")
		}
		if answer == nil {
			return
		}
		if err != nil || len(answer) < minLength || to != everybody && !testNetwork.Contains(to) {
			t.Errorf("got the answer %x to %v (%v)", answer, to, err)
		}
		if _, err := parseOptions(answer[headerLength:]); err != nil {
			t.Error(err)
		}
	})
}
