package services

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestFindLeaks(t *testing.T) {
	t.Parallel()
	hop, resolver := socksAddresses.IPv4, publicResolver.IPv4
	sent := func(destination netip.Addr, port uint16) Packet {
		return Packet{
			Interface: "eth0", Sent: true, EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_UDP,
			Source:      netip.AddrPortFrom(clientAddresses.IPv4, 40000),
			Destination: netip.AddrPortFrom(destination, port),
		}
	}
	received := sent(resolver, 53)
	received.Sent = false
	// Every computer sends these packets.
	solicitation := Packet{
		Sent: true, EtherType: unix.ETH_P_IPV6, Protocol: unix.IPPROTO_ICMPV6, Type: 135,
		Destination: netip.MustParseAddrPort("[ff02::1:ff00:1]:0"),
	}
	local := []Packet{
		solicitation,
		{Sent: true, EtherType: unix.ETH_P_ARP},
		{Interface: "eth1", Sent: true, EtherType: unix.ETH_P_PPP_DISC},
		{Interface: "eth1", Sent: true, EtherType: unix.ETH_P_PPP_SES, PPP: true},
	}
	ping := solicitation
	ping.Type = 128
	// The kernel sends such a packet if nobody waits for a datagram.
	late := Packet{Protocol: unix.IPPROTO_UDP, Source: netip.AddrPortFrom(wireGuardAddresses.IPv4, 51820), Destination: received.Source}
	refusal := Packet{
		Sent: true, Protocol: unix.IPPROTO_ICMP, Type: 3, Destination: netip.AddrPortFrom(wireGuardAddresses.IPv4, 0),
		Refused: Datagram{late.Source, late.Destination},
	}
	lateSegment := Packet{Protocol: unix.IPPROTO_TCP, Source: netip.AddrPortFrom(hop, 1080), Destination: received.Source}
	reset := Packet{Sent: true, Protocol: unix.IPPROTO_TCP, Source: received.Source, Destination: lateSegment.Source, Refused: Datagram{lateSegment.Source, lateSegment.Destination}}
	connection := Packet{Sent: true, Protocol: unix.IPPROTO_TCP, Source: received.Source, Destination: lateSegment.Source}
	overPPP := sent(resolver, 53)
	overPPP.Interface, overPPP.PPP = "eth1", true

	for name, test := range map[string]struct {
		packets []Packet
		allowed []netip.Addr
		want    []string // parts of the error
	}{
		"only the hop":       {append(local, sent(hop, 1080), received), []netip.Addr{hop}, nil},
		"nothing is allowed": {append(local, received), nil, nil},
		"DNS leak": {
			[]Packet{sent(hop, 1080), sent(resolver, 53)}, []netip.Addr{hop}, []string{"1 packets", "> 1.1.1.1:53"}},
		"leak over PPPoE": {
			[]Packet{overPPP}, nil, []string{"1 packets", "eth1 ppp udp 203.0.113.10:40000 > 1.1.1.1:53"}},
		"ping":                          {[]Packet{ping}, nil, []string{"1 packets", "icmp6"}},
		"refusal of a datagram":         {[]Packet{late, refusal, refusal}, nil, nil},
		"refusal without a datagram":    {[]Packet{refusal}, nil, []string{"1 packets", "icmp"}},
		"refusal of an earlier request": {[]Packet{sent(wireGuardAddresses.IPv4, 51820), late, refusal}, nil, []string{"1 packets", "udp"}},
		"reset":                         {[]Packet{lateSegment, reset, reset}, nil, nil},
		"reset without a segment":       {[]Packet{reset}, nil, []string{"1 packets", "tcp"}},
		"reset of an own connection":    {[]Packet{connection, lateSegment, reset}, nil, []string{"1 packets", "tcp"}},
		// Unknown protocols could contain anything.
		"unknown protocol": {
			[]Packet{{Sent: true, EtherType: unix.ETH_P_IPX}}, nil, []string{"1 packets", "ethertype 0x8137"}},
		"capture without packets": {local, []netip.Addr{hop}, []string{"has not sent any packet to " + hop.String()}},
		"both errors": {
			[]Packet{sent(resolver, 53), sent(resolver, 80)}, []netip.Addr{hop},
			[]string{"2 packets", "> 1.1.1.1:53", "> 1.1.1.1:80", "has not sent any packet to " + hop.String()}},
	} {
		err := findLeaks(test.packets, test.allowed, len(test.allowed))
		if (err != nil) != (test.want != nil) {
			t.Errorf("%s: got the error %v", name, err)
			continue
		}
		for _, part := range test.want {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("%s: the error does not contain %q: %v", name, part, err)
			}
		}
	}

	another := netip.MustParseAddr("198.51.100.2")
	for name, test := range map[string]struct {
		packets []Packet
		want    bool // whether there is an error
	}{
		"one":     {[]Packet{sent(hop, 1080)}, false},
		"all":     {[]Packet{sent(hop, 1080), sent(another, 1080)}, false},
		"none":    {local, true},
		"another": {[]Packet{sent(hop, 1080), sent(resolver, 53)}, true},
	} {
		if err := findLeaks(test.packets, []netip.Addr{hop, another}, 1); (err != nil) != test.want {
			t.Errorf("%s of two addresses: got the error %v", name, err)
		}
	}

	inside := sent(resolver, 53)
	inside.PPP = true
	for name, test := range map[string]struct {
		packets []Packet
		want    string
	}{
		"only":    {append(slices.Clone(local), inside, inside), ""},
		"none":    {local, "the client has not used any PPPoE connection"},
		"outside": {[]Packet{inside, sent(hop, 1080)}, "> " + hop.String() + ":1080"},
	} {
		if err := findPPPoELeaks(test.packets); (err != nil) != (test.want != "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s in a PPPoE connection: got the error %v, want %q", name, err, test.want)
		}
	}
}

// Packets that arrive in the last moment must not be lost. In this test, the time is over before the recording starts.
func TestRecordReadsTheLastPackets(t *testing.T) {
	t.Parallel()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	client, router := os.NewFile(uintptr(fds[0]), "client"), os.NewFile(uintptr(fds[1]), "router")
	defer client.Close()
	defer router.Close()
	const count = 3
	for range count {
		if _, err := client.Write(make([]byte, 60)); err != nil {
			t.Fatal(err)
		}
	}
	if err := router.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	c := &Capture{writer: newPcapWriter(io.Discard)}
	err = c.record(&captureLink{name: "eth0", socket: router})
	if len(c.packets) != count {
		t.Errorf("the recording contains %d packets, want %d", len(c.packets), count)
	}
	// Only the kernel's counters of dropped packets are not available for this kind of socket.
	if err == nil || !strings.Contains(err.Error(), "getsockopt") {
		t.Errorf("got the error %v", err)
	}
}

func TestPcapFile(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	w := newPcapWriter(&output)
	now := time.Date(2026, 12, 24, 12, 30, 0, 123_456_789, time.UTC)
	small, large := []byte("frame"), bytes.Repeat([]byte("x"), captureLength+1)
	for _, frame := range [][]byte{small, large} {
		if err := w.write(now, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.flush(); err != nil {
		t.Fatal(err)
	}
	// See https://ietf-opsawg-wg.github.io/draft-ietf-opsawg-pcap/draft-ietf-opsawg-pcap.html
	header := []uint32{0xa1b23c4d, 4<<16 | 2, 0, 0, captureLength, 1}
	seconds, nanoseconds := uint32(now.Unix()), uint32(123_456_789)
	var want []byte
	for _, part := range []any{
		header,
		[]uint32{seconds, nanoseconds, 5, 5}, small,
		[]uint32{seconds, nanoseconds, captureLength, captureLength + 1}, large[:captureLength],
	} {
		var err error
		if want, err = binary.Append(want, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(output.Bytes(), want) {
		t.Errorf("got the file % x, want % x", output.Bytes()[:80], want[:80])
	}
}
