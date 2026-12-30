package services

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const testTimeout = 10 * time.Second

// startDNS starts a DNS server with the records of the lab on the loopback interface.
func startDNS(t *testing.T, address netip.Addr) (*DNSServers, string) {
	t.Helper()
	s := newDNSServers()
	server, err := s.listenOn(t.Context(), net.ListenConfig{}, netip.AddrPortFrom(address, 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	return s, server.String()
}

var loopbackAddresses atomic.Uint32

// newLoopbackAddress returns an address that no other test uses. On 127.0.0.1, another program could take the port of a
// server as soon as the server has stopped, or have the UDP port that belongs to the TCP port of a new server.
func newLoopbackAddress() netip.Addr {
	process := os.Getpid()
	return netip.AddrFrom4([4]byte{127, byte(process >> 8), byte(process), byte(loopbackAddresses.Add(1))})
}

// dialDNS connects to a server and limits the time for everything that the test does with the connection.
func dialDNS(t *testing.T, protocol, server string) net.Conn {
	t.Helper()
	conn, err := net.Dial(protocol, server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testTimeout))
	return conn
}

// exchange sends a message and returns the answer.
func exchange(t *testing.T, conn net.Conn, request []byte) []byte {
	t.Helper()
	tcp := conn.LocalAddr().Network() == "tcp"
	if tcp {
		request = append(binary.BigEndian.AppendUint16(nil, uint16(len(request))), request...)
	}
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, maximumMessage)
	if !tcp {
		n, err := conn.Read(response)
		if err != nil {
			t.Fatal(err)
		}
		return response[:n]
	}
	var length uint16
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, response[:length]); err != nil {
		t.Fatal(err)
	}
	return response[:length]
}

func parseMessage(t *testing.T, content []byte) dnsmessage.Message {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(content); err != nil {
		t.Fatalf("invalid message % x: %v", content, err)
	}
	return message
}

func newQuery(t *testing.T, name string, recordType dnsmessage.Type) []byte {
	t.Helper()
	query, err := newDNSQuery(name, recordType)
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// addressesIn returns the addresses in an answer.
func addressesIn(message dnsmessage.Message) []netip.Addr {
	var addresses []netip.Addr
	for _, answer := range message.Answers {
		switch body := answer.Body.(type) {
		case *dnsmessage.AResource:
			addresses = append(addresses, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			addresses = append(addresses, netip.AddrFrom16(body.AAAA))
		}
	}
	return addresses
}

func TestDNSAnswers(t *testing.T) {
	t.Parallel()
	address := newLoopbackAddress()
	s, server := startDNS(t, address)
	s.Add("Added.Test", netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("::1"))
	s.Add("empty.test")
	web := webAddresses.All()
	for _, test := range []struct {
		name       string
		recordType dnsmessage.Type
		want       []netip.Addr
		code       dnsmessage.RCode
	}{
		{WebName, dnsmessage.TypeA, web[:1], dnsmessage.RCodeSuccess},
		{WebName, dnsmessage.TypeAAAA, web[1:], dnsmessage.RCodeSuccess},
		{"WEB.Test", dnsmessage.TypeA, web[:1], dnsmessage.RCodeSuccess},
		{"check.torproject.org", dnsmessage.TypeA, web[:1], dnsmessage.RCodeSuccess},
		{"api6.ipify.org", dnsmessage.TypeAAAA, web[1:], dnsmessage.RCodeSuccess},
		// The name exists, but not with this type.
		{WebIPv4Name, dnsmessage.TypeAAAA, nil, dnsmessage.RCodeSuccess},
		{WebIPv6Name, dnsmessage.TypeA, nil, dnsmessage.RCodeSuccess},
		{WebName, dnsmessage.TypeMX, nil, dnsmessage.RCodeSuccess},
		{"empty.test", dnsmessage.TypeA, nil, dnsmessage.RCodeSuccess},
		{"missing.test", dnsmessage.TypeA, nil, dnsmessage.RCodeNameError},
		{"added.test", dnsmessage.TypeA, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")},
			dnsmessage.RCodeSuccess},
		{ResolverName, dnsmessage.TypeA, []netip.Addr{address}, dnsmessage.RCodeSuccess},
		{ResolverName, dnsmessage.TypeAAAA, nil, dnsmessage.RCodeSuccess},
	} {
		for _, protocol := range []string{"udp", "tcp"} {
			request := newQuery(t, test.name, test.recordType)
			response := parseMessage(t, exchange(t, dialDNS(t, protocol, server), request))
			question := parseMessage(t, request)
			if response.ID != question.ID || !response.Response || !response.RecursionDesired || response.Truncated ||
				!slices.Equal(response.Questions, question.Questions) {
				t.Errorf("%s %v over %s: the answer does not belong to the question: %s",
					test.name, test.recordType, protocol, response.GoString())
			}
			if response.RCode != test.code || !slices.Equal(addressesIn(response), test.want) {
				t.Errorf("%s %v over %s: got %v %v, want %v %v", test.name, test.recordType, protocol,
					response.RCode, addressesIn(response), test.code, test.want)
			}
			// Without this record, clients do not remember that there is no answer.
			if hasAuthority := len(response.Authorities) == 1; hasAuthority != (test.want == nil) {
				t.Errorf("%s %v over %s: unexpected authorities %v",
					test.name, test.recordType, protocol, response.Authorities)
			}
		}
	}
}

func TestDNSOverIPv6(t *testing.T) {
	t.Parallel()
	_, server := startDNS(t, netip.IPv6Loopback())
	response := parseMessage(t, exchange(t, dialDNS(t, "udp", server), newQuery(t, ResolverName, dnsmessage.TypeAAAA)))
	if got := addressesIn(response); !slices.Equal(got, []netip.Addr{netip.IPv6Loopback()}) {
		t.Errorf("the server has the address %v according to its answer", got)
	}
}

// withEDNS returns a query of a client that accepts answers of the given size over UDP.
func withEDNS(t *testing.T, query []byte, size int) []byte {
	t.Helper()
	message := parseMessage(t, query)
	option := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
	if err := option.Header.SetEDNS0(size, dnsmessage.RCodeSuccess, false); err != nil {
		t.Fatal(err)
	}
	message.Additionals = append(message.Additionals, option)
	return pack(message)
}

func TestLargeDNSAnswers(t *testing.T) {
	t.Parallel()
	s, server := startDNS(t, newLoopbackAddress())
	s.mu.Lock()
	s.records["small.test"] = dnsRecords{text: strings.Repeat("x", 200)}   // below the limit that applies to all clients
	s.records["medium.test"] = dnsRecords{text: strings.Repeat("x", 1000)} // between the two limits for UDP
	s.mu.Unlock()
	for _, test := range []struct {
		name     string
		protocol string
		size     int // that the client accepts, or 0
		want     int // length of the text, or 0 if the answer is truncated
	}{
		{LargeName, "tcp", 0, largeTextLength},
		{LargeName, "udp", 0, 0},
		{LargeName, "udp", 4096, 0}, // The server does not send packets of this size.
		{"medium.test", "tcp", 0, 1000},
		{"medium.test", "udp", 0, 0},
		{"medium.test", "udp", 100, 0},
		{"small.test", "udp", 0, 200},
		{"small.test", "udp", 100, 200}, // The minimum size applies.
		{"medium.test", "udp", 1232, 1000},
	} {
		request := newQuery(t, test.name, dnsmessage.TypeTXT)
		if test.size > 0 {
			request = withEDNS(t, request, test.size)
		}
		content := exchange(t, dialDNS(t, test.protocol, server), request)
		response := parseMessage(t, content)
		got := 0
		for _, answer := range response.Answers {
			got += len(strings.Join(answer.Body.(*dnsmessage.TXTResource).TXT, ""))
		}
		if got != test.want || response.Truncated != (test.want == 0) {
			t.Errorf("%+v: got a text of %d characters, truncated: %v", test, got, response.Truncated)
		}
		limit := max(minimumUDPSize, min(test.size, maximumUDPSize))
		if test.protocol == "udp" && len(content) > limit {
			t.Errorf("%+v: the answer has %d bytes", test, len(content))
		}
		if extended := len(response.Additionals) == 1; extended != (test.size > 0) {
			t.Errorf("%+v: unexpected additional records %v", test, response.Additionals)
		}
	}
}

func TestSeveralDNSQueriesInOneConnection(t *testing.T) {
	t.Parallel()
	_, server := startDNS(t, newLoopbackAddress())
	conn := dialDNS(t, "tcp", server)
	for range 3 {
		response := parseMessage(t, exchange(t, conn, newQuery(t, WebName, dnsmessage.TypeA)))
		if len(response.Answers) != 1 {
			t.Errorf("unexpected answer %s", response.GoString())
		}
	}
}

func TestInvalidDNSQueries(t *testing.T) {
	t.Parallel()
	s := newDNSServers()
	query := newQuery(t, WebName, dnsmessage.TypeA)
	isResponse := slices.Clone(query)
	isResponse[2] |= 1 << 7
	for name, request := range map[string][]byte{
		"empty": {}, "header without an end": query[:11], "response": isResponse, "text": []byte("GET / HTTP/1.0\r\n\r\n"),
	} {
		// If the server answered other responses, two servers could talk to each other forever.
		if response := s.respond(request, Query{}); response != nil && name != "text" {
			t.Errorf("%s: got the answer % x", name, response)
		}
	}
	response := parseMessage(t, s.respond(query[:len(query)-1], Query{}))
	if response.RCode != dnsmessage.RCodeFormatError || response.ID != parseMessage(t, query).ID {
		t.Errorf("a query without an end has the answer %s", response.GoString())
	}
	if queries := s.Queries(); len(queries) != 0 {
		t.Errorf("the servers have recorded invalid queries: %v", queries)
	}
}

func TestDNSServerSurvivesInvalidQueries(t *testing.T) {
	t.Parallel()
	_, server := startDNS(t, newLoopbackAddress())
	udp := dialDNS(t, "udp", server)
	if _, err := udp.Write([]byte("invalid")); err != nil {
		t.Fatal(err)
	}
	if response := parseMessage(t, exchange(t, udp, newQuery(t, WebName, dnsmessage.TypeA))); len(response.Answers) != 1 {
		t.Errorf("unexpected answer %s", response.GoString())
	}
	// Over TCP, the server gives up the connection.
	tcp := dialDNS(t, "tcp", server)
	if _, err := tcp.Write([]byte("\x00\x07invalid")); err != nil {
		t.Fatal(err)
	}
	if content, err := io.ReadAll(tcp); err != nil || len(content) > 0 {
		t.Errorf("got %q and the error %v instead of the end of the connection", content, err)
	}
}

func TestDNSQueriesAreRecorded(t *testing.T) {
	t.Parallel()
	address := newLoopbackAddress()
	s, server := startDNS(t, address)
	begin := time.Now()
	udp, tcp := dialDNS(t, "udp", server), dialDNS(t, "tcp", server)
	exchange(t, udp, newQuery(t, "Web.Test", dnsmessage.TypeA))
	exchange(t, tcp, newQuery(t, "missing.test", dnsmessage.TypeAAAA))
	got := s.Queries()
	if len(got) != 2 {
		t.Fatalf("got the queries %v", got)
	}
	for i, want := range []Query{
		{Client: netip.MustParseAddrPort(udp.LocalAddr().String()), Protocol: "udp", Name: WebName, Type: "A"},
		{Client: netip.MustParseAddrPort(tcp.LocalAddr().String()), Protocol: "tcp", Name: "missing.test", Type: "AAAA"},
	} {
		if got[i].Time.Before(begin) || got[i].Time.After(time.Now()) {
			t.Errorf("the query %v has a wrong time", got[i])
		}
		want.Time, want.Server = got[i].Time, address
		if got[i] != want {
			t.Errorf("got the query %v, want %v", got[i], want)
		}
	}
	line := got[1].String()
	for _, part := range []string{
		tcp.LocalAddr().String(), "asks " + address.String() + " over tcp for missing.test AAAA",
	} {
		if !strings.Contains(line, part) {
			t.Errorf("the line %q does not contain %q", line, part)
		}
	}
}

// close must not wait for clients, which can keep their connections for a long time.
func TestDNSServersStopWithOpenConnections(t *testing.T) {
	t.Parallel()
	s, server := startDNS(t, newLoopbackAddress())
	conn := dialDNS(t, "tcp", server)
	exchange(t, conn, newQuery(t, WebName, dnsmessage.TypeA))
	stopped := make(chan struct{})
	go func() {
		s.close()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(testTimeout):
		t.Fatal("the servers do not stop")
	}
	if _, err := io.Copy(io.Discard, conn); err != nil && !bytes.Contains([]byte(err.Error()), []byte("reset")) {
		t.Errorf("the connection has not ended: %v", err)
	}
	// When another test starts a program at the same time, the new process has a copy of the socket for a moment.
	for deadline := time.Now().Add(testTimeout); ; time.Sleep(pollInterval) {
		conn, err := net.Dial("tcp", server)
		if err != nil {
			break
		}
		conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("the server still accepts connections")
		}
	}
	// Servers that start later end immediately.
	if _, err := s.listenOn(t.Context(), net.ListenConfig{}, netip.AddrPortFrom(newLoopbackAddress(), 0)); err != nil {
		t.Error(err)
	}
	s.running.Wait()
}
