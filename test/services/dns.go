package services

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The names that all DNS servers of the lab know, in addition to those that a test adds with [DNSServers.Add]. The
// domain test is reserved for such purposes, so these names can never exist on the internet.
const (
	// WebName belongs to the web server. It has an IPv4 and an IPv6 address.
	WebName = "web.test"
	// WebIPv4Name and WebIPv6Name also belong to it, but have only one address.
	WebIPv4Name = "ipv4.web.test"
	WebIPv6Name = "ipv6.web.test"
	// ResolverName has the address of the DNS server that answers the query. This shows which one a program uses.
	ResolverName = "resolver.test"
	// LargeName has a TXT record that does not fit into a UDP packet. The client has to ask again over TCP.
	LargeName = "large.test"
)

const (
	dnsPort = 53
	// dnsTTL is how long clients may store an answer, in seconds.
	dnsTTL = 60
	// minimumUDPSize is the size of an answer that every client accepts, and maximumUDPSize the largest one that the
	// servers send even if the client accepts more. It fits into the packets of all tunnels.
	minimumUDPSize = 512
	maximumUDPSize = 1232
	// maximumMessage is the size of the largest DNS message.
	maximumMessage = 1<<16 - 1
	// largeTextLength is the length of the text of LargeName.
	largeTextLength = 4000
	// maximumTextPart is the length at which a text has to be split.
	maximumTextPart = 255
	// idleTimeout is how long a TCP connection waits for the next query.
	idleTimeout = 30 * time.Second
)

// DNSServers are the DNS servers of the lab. All of them give the same answers.
type DNSServers struct {
	// Provider has the addresses that the provider assigns to the client. Its configuration contains them.
	Provider Addresses `json:"provider"`
	// Public has the addresses of a well-known server on the internet.
	Public Addresses `json:"public"`

	mu      sync.Mutex // protects the following fields
	records map[string]dnsRecords
	queries []Query

	stopping context.Context // ends when close is called
	stop     context.CancelFunc
	running  sync.WaitGroup
}

type dnsRecords struct {
	addresses []netip.Addr
	text      string
}

// A Query is a question that a DNS server of the lab has received.
type Query struct {
	Time time.Time
	// Server is the address of the server, which tells the servers of the provider, of the VPNs and of the internet
	// apart.
	Server netip.Addr
	Client netip.AddrPort
	// Protocol is udp or tcp.
	Protocol string
	// Name is in lowercase and does not end with a dot.
	Name string
	// Type is the type of the record, for example AAAA.
	Type string
}

func (q Query) String() string {
	return fmt.Sprintf("%s %s asks %s over %s for %s %s",
		q.Time.Format(time.RFC3339Nano), q.Client, q.Server, q.Protocol, q.Name, q.Type)
}

func newDNSServers() *DNSServers {
	s := &DNSServers{Provider: homeNetwork.router, Public: publicResolver, records: make(map[string]dnsRecords)}
	s.stopping, s.stop = context.WithCancel(context.Background())
	s.records[LargeName] = dnsRecords{text: strings.Repeat("large ", largeTextLength)[:largeTextLength]}
	for name, addresses := range map[string]Addresses{
		WebName:         webAddresses,
		socksName:       socksAddresses,
		httpProxyName:   httpProxyAddresses,
		sshName:         sshAddresses,
		openVPNName:     openVPNAddresses,
		wireGuardName:   wireGuardAddresses,
		openConnectName: openConnectAddresses,
		// Well-known services that tell clients their address. In the lab, the web server replaces them.
		"api64.ipify.org":      webAddresses,
		"wtfismyip.com":        webAddresses,
		"check.torproject.org": webAddresses,
		// Examples in the documentation
		"example.com": webAddresses,
		"example.net": webAddresses,
		"example.org": webAddresses,
	} {
		s.Add(name, addresses.All()...)
	}
	for _, name := range []string{WebIPv4Name, "api.ipify.org", "api4.ipify.org", "ipv4.wtfismyip.com"} {
		s.Add(name, webAddresses.IPv4)
	}
	for _, name := range []string{WebIPv6Name, "api6.ipify.org", "ipv6.wtfismyip.com"} {
		s.Add(name, webAddresses.IPv6)
	}
	return s
}

// Add adds or replaces a name with its addresses. If there are none, the name exists nevertheless.
func (s *DNSServers) Add(name string, addresses ...netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[strings.ToLower(name)] = dnsRecords{addresses: addresses}
}

// Queries returns all queries so far.
func (s *DNSServers) Queries() []Query {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.queries)
}

// listen starts a server on a machine, which does not need to have the addresses yet.
func (s *DNSServers) listen(ctx context.Context, m *Machine, addresses ...netip.Addr) error {
	return m.Do(func() error {
		for _, address := range addresses {
			if _, err := s.listenOn(ctx, listenConfig, netip.AddrPortFrom(address, dnsPort)); err != nil {
				return fmt.Errorf("cannot start a DNS server on %s: %w", m.Name, err)
			}
		}
		return nil
	})
}

// listenOn starts a server in the current network namespace and returns its address. If the port is 0, the kernel
// chooses one.
func (s *DNSServers) listenOn(ctx context.Context, config net.ListenConfig, address netip.AddrPort) (net.Addr, error) {
	listener, err := config.Listen(ctx, "tcp", address.String())
	if err != nil {
		return nil, err
	}
	conn, err := config.ListenPacket(ctx, "udp", listener.Addr().String())
	if err != nil {
		listener.Close()
		return nil, err
	}
	s.running.Go(func() {
		<-s.stopping.Done()
		listener.Close()
		conn.Close()
	})
	s.running.Go(func() { s.serveUDP(conn.(*net.UDPConn), address.Addr()) })
	s.running.Go(func() { s.serveTCP(listener, address.Addr()) })
	return listener.Addr(), nil
}

// close stops all servers and waits until they have released their ports.
func (s *DNSServers) close() {
	s.stop()
	s.running.Wait()
}

func (s *DNSServers) serveUDP(conn *net.UDPConn, server netip.Addr) {
	buffer := make([]byte, maximumMessage)
	for {
		n, client, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		if response := s.respond(buffer[:n], Query{Server: server, Client: client, Protocol: "udp"}); response != nil {
			conn.WriteToUDPAddrPort(response, client)
		}
	}
}

func (s *DNSServers) serveTCP(listener net.Listener, server netip.Addr) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s.running.Go(func() { s.serveConnection(conn, server) })
	}
}

// serveConnection answers the queries of a TCP connection. The length precedes each message.
func (s *DNSServers) serveConnection(conn net.Conn, server netip.Addr) {
	defer conn.Close()
	defer context.AfterFunc(s.stopping, func() { conn.Close() })()
	client := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	for {
		conn.SetDeadline(time.Now().Add(idleTimeout))
		var length uint16
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			return
		}
		request := make([]byte, length)
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		response := s.respond(request, Query{Server: server, Client: client, Protocol: "tcp"})
		if response == nil {
			return
		}
		message := append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...)
		if _, err := conn.Write(message); err != nil {
			return
		}
	}
}

// respond returns the answer to a query, or nil if the query is so broken that it cannot be answered. The caller has
// filled in where the query comes from.
func (s *DNSServers) respond(request []byte, query Query) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(request)
	if err != nil || header.Response {
		return nil
	}
	response := dnsmessage.Message{Header: dnsmessage.Header{
		ID: header.ID, Response: true, Authoritative: true,
		RecursionDesired: header.RecursionDesired, RecursionAvailable: true,
	}}
	question, err := parser.Question()
	if err != nil {
		response.RCode = dnsmessage.RCodeFormatError
		return pack(response)
	}
	response.Questions = []dnsmessage.Question{question}

	records, exists := s.lookUp(question, query)
	response.Answers = records.answers(question)
	if !exists {
		response.RCode = dnsmessage.RCodeNameError
	}
	if len(response.Answers) == 0 {
		response.Authorities = []dnsmessage.Resource{newAuthorityRecord(question.Name)}
	}
	limit, extended := udpSize(&parser)
	if extended {
		option := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
		option.Header.SetEDNS0(maximumUDPSize, dnsmessage.RCodeSuccess, false)
		response.Additionals = append(response.Additionals, option)
	}
	if query.Protocol == "tcp" {
		limit = maximumMessage
	}
	content := pack(response)
	if len(content) > limit {
		response.Truncated = true
		response.Answers = nil
		content = pack(response)
	}
	return content
}

// lookUp records a query and returns what the servers know about the name.
func (s *DNSServers) lookUp(question dnsmessage.Question, query Query) (records dnsRecords, exists bool) {
	query.Time = time.Now()
	query.Client = netip.AddrPortFrom(query.Client.Addr().Unmap(), query.Client.Port())
	query.Name = strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	query.Type = strings.TrimPrefix(question.Type.String(), "Type")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, query)
	if query.Name == ResolverName {
		return dnsRecords{addresses: []netip.Addr{query.Server}}, true
	}
	records, exists = s.records[query.Name]
	return records, exists
}

// answers returns the records that answer a question.
func (r dnsRecords) answers(question dnsmessage.Question) []dnsmessage.Resource {
	var bodies []dnsmessage.ResourceBody
	switch question.Type {
	case dnsmessage.TypeA:
		for _, address := range r.addresses {
			if address.Is4() {
				bodies = append(bodies, &dnsmessage.AResource{A: address.As4()})
			}
		}
	case dnsmessage.TypeAAAA:
		for _, address := range r.addresses {
			if address.Is6() {
				bodies = append(bodies, &dnsmessage.AAAAResource{AAAA: address.As16()})
			}
		}
	case dnsmessage.TypeTXT:
		if r.text != "" {
			var parts []string
			for part := range slices.Chunk([]byte(r.text), maximumTextPart) {
				parts = append(parts, string(part))
			}
			bodies = append(bodies, &dnsmessage.TXTResource{TXT: parts})
		}
	}
	var answers []dnsmessage.Resource
	for _, body := range bodies {
		answers = append(answers, newRecord(question.Name, question.Type, body))
	}
	return answers
}

func newRecord(name dnsmessage.Name, recordType dnsmessage.Type, body dnsmessage.ResourceBody) dnsmessage.Resource {
	header := dnsmessage.ResourceHeader{Name: name, Type: recordType, Class: dnsmessage.ClassINET, TTL: dnsTTL}
	return dnsmessage.Resource{Header: header, Body: body}
}

// newAuthorityRecord returns a record that tells clients how long they may remember that there is no answer.
func newAuthorityRecord(name dnsmessage.Name) dnsmessage.Resource {
	return newRecord(name, dnsmessage.TypeSOA, &dnsmessage.SOAResource{
		NS: name, MBox: name, Serial: 1, Refresh: dnsTTL, Retry: dnsTTL, Expire: dnsTTL, MinTTL: dnsTTL,
	})
}

// udpSize returns the size of the largest answer that may be sent over UDP. It also says whether the client supports
// the extension EDNS0, with which it can set the size. The parser has read the first question.
func udpSize(parser *dnsmessage.Parser) (size int, extended bool) {
	for _, skip := range []func() error{parser.SkipAllQuestions, parser.SkipAllAnswers, parser.SkipAllAuthorities} {
		if skip() != nil {
			return minimumUDPSize, false
		}
	}
	for {
		header, err := parser.AdditionalHeader()
		if err != nil {
			return minimumUDPSize, false
		}
		if header.Type == dnsmessage.TypeOPT {
			return min(max(int(header.Class), minimumUDPSize), maximumUDPSize), true
		}
		if parser.SkipAdditional() != nil {
			return minimumUDPSize, false
		}
	}
}

// pack encodes a message. This cannot fail for messages that the server has composed.
func pack(message dnsmessage.Message) []byte {
	content, err := message.Pack()
	if err != nil {
		panic(err)
	}
	return content
}
