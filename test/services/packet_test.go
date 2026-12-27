package services

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// frame joins the parts of a frame, which are written in hexadecimal digits.
func frame(t *testing.T, parts ...string) []byte {
	t.Helper()
	content, err := hex.DecodeString(strings.ReplaceAll(strings.Join(parts, ""), " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// Parts of frames
const (
	macAddresses = "020000000001 0a0b0c0d0e0f"
	etherIPv4    = macAddresses + "0800"
	etherIPv6    = macAddresses + "86dd"
	etherPPPoE   = macAddresses + "8864 11 00 0001 0030" // version, code, session, length

	// From 203.0.113.10 to 1.1.1.1. The protocol is missing between the parts.
	ipv4Start = "45 00 0020 0001 0000 40"
	ipv4End   = "0000 cb00710a 01010101"
	// From 2001:db8:203::10 to 2606:4700:4700::1111. The type of the next header is missing.
	ipv6Start = "60000000 0010"
	ipv6End   = "40 20010db8020300000000000000000010 26064700470000000000000000001111"

	dnsPorts = "9c40 0035 0010 0000" // UDP header from port 40000 to 53
	tcpPorts = "9c41 01bb 00000000 00000000"
)

func TestDecodeFrame(t *testing.T) {
	t.Parallel()
	const client, server = "203.0.113.10", "1.1.1.1"
	const client6, server6 = "2001:db8:203::10", "2606:4700:4700::1111"
	refused := Datagram{netip.MustParseAddrPort(client + ":40000"), netip.MustParseAddrPort(server + ":53")}
	refused6 := Datagram{netip.MustParseAddrPort("[" + client6 + "]:40000"), netip.MustParseAddrPort("[" + server6 + "]:53")}
	for name, test := range map[string]struct {
		frame       []byte
		source      string // empty if the frame does not belong to the internet protocol
		destination string
		want        Packet
	}{
		"UDP": {frame(t, etherIPv4, ipv4Start, "11", ipv4End, dnsPorts), client + ":40000", server + ":53",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_UDP}},
		"TCP": {frame(t, etherIPv4, ipv4Start, "06", ipv4End, tcpPorts), client + ":40001", server + ":443",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_TCP}},
		"TCP reset": {frame(t, etherIPv4, ipv4Start, "06", ipv4End, tcpPorts, "50 14 0000 0000 0000"), client + ":40001", server + ":443",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_TCP, Refused: Datagram{
				netip.MustParseAddrPort(server + ":443"), netip.MustParseAddrPort(client + ":40001")}}},
		"other TCP flags": {frame(t, etherIPv4, ipv4Start, "06", ipv4End, tcpPorts, "50 1b 0000 0000 0000"), client + ":40001", server + ":443",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_TCP}},
		"ICMP": {frame(t, etherIPv4, ipv4Start, "01", ipv4End, "08 00 0000"), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_ICMP, Type: 8}},
		"refused datagram": {
			frame(t, etherIPv4, ipv4Start, "01", ipv4End, "03 03 0000 00000000", ipv4Start, "11", ipv4End, dnsPorts), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_ICMP, Type: 3, Refused: refused}},
		"refused datagram over IPv6": {
			frame(t, etherIPv6, ipv6Start, "3a", ipv6End, "01 04 0000 00000000", ipv6Start, "11", ipv6End, dnsPorts),
			"[" + client6 + "]:0", "[" + server6 + "]:0",
			Packet{EtherType: unix.ETH_P_IPV6, Protocol: unix.IPPROTO_ICMPV6, Type: 1, Refused: refused6}},
		"refused packet of another protocol": {
			frame(t, etherIPv4, ipv4Start, "01", ipv4End, "03 03 0000 00000000", ipv4Start, "06", ipv4End, tcpPorts), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_ICMP, Type: 3}},
		"refused datagram without a header": {
			frame(t, etherIPv4, ipv4Start, "01", ipv4End, "03 03 0000 00000000", ipv4Start), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_ICMP, Type: 3}},
		"unreachable host": {
			frame(t, etherIPv4, ipv4Start, "01", ipv4End, "03 01 0000 00000000", ipv4Start, "11", ipv4End, dnsPorts), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_ICMP, Type: 3}},
		"unknown transport protocol": {frame(t, etherIPv4, ipv4Start, "2f", ipv4End, "0000"), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_GRE}},
		"IPv4 with options": {
			frame(t, etherIPv4, "46", ipv4Start[2:], "11", ipv4End, "01010101", dnsPorts), client + ":40000", server + ":53",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_UDP}},
		"second fragment": {
			frame(t, etherIPv4, "45 00 0020 0001 0010 40", "11", ipv4End, dnsPorts), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_UDP}},
		"UDP without ports": {frame(t, etherIPv4, ipv4Start, "11", ipv4End, "9c"), client + ":0", server + ":0",
			Packet{EtherType: unix.ETH_P_IP, Protocol: unix.IPPROTO_UDP}},
		"UDP over IPv6": {
			frame(t, etherIPv6, ipv6Start, "11", ipv6End, dnsPorts), "[" + client6 + "]:40000", "[" + server6 + "]:53",
			Packet{EtherType: unix.ETH_P_IPV6, Protocol: unix.IPPROTO_UDP}},
		"neighbor solicitation": {
			frame(t, etherIPv6, ipv6Start, "3a", ipv6End, "87 00 0000"), "[" + client6 + "]:0", "[" + server6 + "]:0",
			Packet{EtherType: unix.ETH_P_IPV6, Protocol: unix.IPPROTO_ICMPV6, Type: 135}},
		"listener report behind an extension header": {
			frame(t, etherIPv6, ipv6Start, "00", ipv6End, "3a 00 0502 0000 0100", "8f 00 0000"),
			"[" + client6 + "]:0", "[" + server6 + "]:0",
			Packet{EtherType: unix.ETH_P_IPV6, Protocol: unix.IPPROTO_ICMPV6, Type: 143}},
		"first fragment over IPv6": {
			frame(t, etherIPv6, ipv6Start, "2c", ipv6End, "11 00 0001 00000001", dnsPorts),
			"[" + client6 + "]:40000", "[" + server6 + "]:53",
			Packet{EtherType: unix.ETH_P_IPV6, Protocol: unix.IPPROTO_UDP}},
		"second fragment over IPv6": {
			frame(t, etherIPv6, ipv6Start, "2c", ipv6End, "11 00 0010 00000001", dnsPorts),
			"[" + client6 + "]:0", "[" + server6 + "]:0",
			Packet{EtherType: unix.ETH_P_IPV6, Protocol: unix.IPPROTO_UDP}},
		"IPv4 over PPPoE": {
			frame(t, etherPPPoE, "0021", ipv4Start, "11", ipv4End, dnsPorts), client + ":40000", server + ":53",
			Packet{EtherType: unix.ETH_P_IP, PPP: true, Protocol: unix.IPPROTO_UDP}},
		"IPv6 over PPPoE": {
			frame(t, etherPPPoE, "0057", ipv6Start, "11", ipv6End, dnsPorts), "[" + client6 + "]:40000", "[" + server6 + "]:53",
			Packet{EtherType: unix.ETH_P_IPV6, PPP: true, Protocol: unix.IPPROTO_UDP}},
		"management of a PPPoE connection": {frame(t, etherPPPoE, "c021 01010000"), "", "",
			Packet{EtherType: unix.ETH_P_PPP_SES, PPP: true}},
		"ARP":             {frame(t, macAddresses, "0806 0001"), "", "", Packet{EtherType: unix.ETH_P_ARP}},
		"empty frame":     {nil, "", "", Packet{}},
		"no whole header": {frame(t, etherIPv4, ipv4Start), "", "", Packet{EtherType: unix.ETH_P_IP}},
	} {
		want := test.want
		want.Length = len(test.frame)
		if test.source != "" {
			want.Source, want.Destination = netip.MustParseAddrPort(test.source), netip.MustParseAddrPort(test.destination)
		}
		if got := decodeFrame(test.frame); got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
}

// Whatever arrives, the capture must not fail.
func FuzzDecodeFrame(f *testing.F) {
	for _, seed := range []string{
		etherIPv4 + ipv4Start + "11" + ipv4End + dnsPorts,
		etherIPv6 + ipv6Start + "00" + ipv6End + "3a 00 0502 0000 0100 8f 00 0000",
		etherPPPoE + "0057" + ipv6Start + "2c" + ipv6End + "11 00 0010 00000001" + dnsPorts,
		etherIPv4 + ipv4Start + "01" + ipv4End + "03 03 0000 00000000" + ipv4Start + "11" + ipv4End + dnsPorts,
	} {
		content, err := hex.DecodeString(strings.ReplaceAll(seed, " ", ""))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(content)
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		if packet := decodeFrame(content); packet.Length != len(content) || packet.String() == "" {
			t.Errorf("unexpected packet %+v", packet)
		}
	})
}

func TestPacketString(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 30, 0, 1000, time.UTC)
	for _, test := range []struct {
		content []byte
		want    string
	}{
		{frame(t, etherIPv4, ipv4Start, "11", ipv4End, dnsPorts),
			"udp 203.0.113.10:40000 > 1.1.1.1:53 (42 bytes)"},
		{frame(t, etherPPPoE, "0021", ipv4Start, "11", ipv4End, dnsPorts),
			"ppp udp 203.0.113.10:40000 > 1.1.1.1:53 (50 bytes)"},
		{frame(t, etherIPv4, ipv4Start, "2f", ipv4End), "protocol 47 203.0.113.10:0 > 1.1.1.1:0 (34 bytes)"},
		{frame(t, macAddresses, "0806 0001"), "ethertype 0x0806 (16 bytes)"},
		{frame(t, etherPPPoE, "c021 01010000"), "ppp ethertype 0x8864 (26 bytes)"},
	} {
		packet := decodeFrame(test.content)
		packet.Time, packet.Interface = now, "eth0"
		if got := packet.String(); got != "12:30:00.000001 eth0 "+test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}
