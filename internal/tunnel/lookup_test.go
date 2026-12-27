package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// zone contains the addresses of the names that a DNS server knows.
type zone map[string][]string

// dnsServers simulates DNS servers.
type dnsServers struct {
	zones map[string]zone // by the address of the server
	// ignored contains servers with the type of the queries that they do not answer, or with 0 if they answer none at all.
	ignored map[string]dnsmessage.Type

	mu      sync.Mutex
	queries []string             // server, type and name, in the order of arrival
	asked   map[string]time.Time // the time of the last query with the same content
}

var errRefused = errors.New("connection refused")

// dial connects to a server like the function in [nameServers]. A server without a zone refuses the connection.
func (d *dnsServers) dial(ctx context.Context, _ string, address netip.Addr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	server := address.String()
	names, exists := d.zones[server]
	if !exists {
		return nil, errRefused
	}
	client, conn := net.Pipe() // The resolver uses the format for TCP if a connection is not one for packets.
	go func() {
		defer conn.Close()
		length := make([]byte, 2)
		if _, err := io.ReadFull(conn, length); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		var message dnsmessage.Message
		if err := message.Unpack(query); err != nil {
			panic(err)
		}
		question := message.Questions[0]
		d.record(fmt.Sprintf("%s %s %s", server, strings.TrimPrefix(question.Type.String(), "Type"), question.Name))
		if ignored, ok := d.ignored[server]; ok && (ignored == 0 || ignored == question.Type) {
			io.Copy(io.Discard, conn) // until the client gives up
			return
		}
		answer, err := names.answer(message.ID, question).AppendPack(make([]byte, 2))
		if err != nil {
			panic(err)
		}
		binary.BigEndian.PutUint16(answer, uint16(len(answer)-2))
		conn.Write(answer)
	}()
	return client, nil
}

// record stores a query. In a bubble, the resolver has the time to repeat a query before its context ends, because both timers
// expire at the same moment. This does not count.
func (d *dnsServers) record(query string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if last, ok := d.asked[query]; ok && time.Since(last) == lookupTimeout {
		return
	}
	if d.asked == nil {
		d.asked = make(map[string]time.Time)
	}
	d.queries, d.asked[query] = append(d.queries, query), time.Now()
}

// recorded returns the queries so far.
func (d *dnsServers) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.queries)
}

func (z zone) answer(id uint16, question dnsmessage.Question) *dnsmessage.Message {
	answer := &dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{question},
	}
	texts, exists := z[question.Name.String()]
	if !exists {
		answer.RCode = dnsmessage.RCodeNameError
	}
	for _, text := range texts {
		header := dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: 60}
		switch address := netip.MustParseAddr(text); {
		case address.Is4() && question.Type == dnsmessage.TypeA:
			answer.Answers = append(answer.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: address.As4()}})
		case address.Is6() && question.Type == dnsmessage.TypeAAAA:
			answer.Answers = append(answer.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: address.As16()}})
		}
	}
	return answer
}

func TestNameServers(t *testing.T) {
	// The resolver creates its state at the first lookup. In a bubble, others could not use it later.
	new(net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errRefused }}).
		LookupNetIP(t.Context(), "ip", "example.org")

	const name, first, second, third = "vpn.example.org", "10.0.0.1", "10.0.0.2", "fd00::3"
	private := zone{name + ".": {"2001:db8::1", "192.0.2.1", "192.0.2.2"}, "ipv6.example.org.": {"2001:db8::2"}, "empty.example.org.": {}}
	public := zone{}
	for title, test := range map[string]struct {
		servers *dnsServers
		name    string
		want    string // the addresses or the error
		queries string
		takes   time.Duration
	}{
		"both versions": {
			&dnsServers{zones: map[string]zone{first: private}}, name, "[192.0.2.1 192.0.2.2 2001:db8::1]", "10.0.0.1", 0,
		},
		"only IPv6": {
			&dnsServers{zones: map[string]zone{first: private}}, "ipv6.example.org", "[2001:db8::2]", "10.0.0.1", 0,
		},
		"complete name": {
			&dnsServers{zones: map[string]zone{first: private}}, name + ".", "[192.0.2.1 192.0.2.2 2001:db8::1]", "10.0.0.1", 0,
		},
		"only the first one knows it": {
			&dnsServers{zones: map[string]zone{first: private, second: public}}, name, "[192.0.2.1 192.0.2.2 2001:db8::1]", "10.0.0.1", 0,
		},
		"only the second one knows it": {
			&dnsServers{zones: map[string]zone{first: public, second: private}}, name, "no such host", "10.0.0.1", 0,
		},
		"no address": {
			&dnsServers{zones: map[string]zone{first: private, second: private}}, "empty.example.org", "no such host", "10.0.0.1", 0,
		},
		"the first one is not reachable": {
			&dnsServers{zones: map[string]zone{second: private}}, name, "[192.0.2.1 192.0.2.2 2001:db8::1]", "10.0.0.2", 0,
		},
		"the first one does not answer": {
			&dnsServers{zones: map[string]zone{first: private, second: public, third: private}, ignored: map[string]dnsmessage.Type{first: 0}},
			name, "no such host", "10.0.0.1 10.0.0.2", lookupTimeout,
		},
		"no answer for IPv6": {
			&dnsServers{zones: map[string]zone{first: private, second: public}, ignored: map[string]dnsmessage.Type{first: dnsmessage.TypeAAAA}},
			name, "[192.0.2.1 192.0.2.2]", "10.0.0.1", lookupTimeout,
		},
		"no answer for IPv4": {
			&dnsServers{zones: map[string]zone{first: private, second: public}, ignored: map[string]dnsmessage.Type{first: dnsmessage.TypeA}},
			name, "[2001:db8::1]", "10.0.0.1", lookupTimeout,
		},
		// The missing answer could be the one with the address.
		"no complete answer": {
			&dnsServers{
				zones:   map[string]zone{first: private, second: private},
				ignored: map[string]dnsmessage.Type{first: dnsmessage.TypeAAAA},
			}, "ipv6.example.org", "[2001:db8::2]", "10.0.0.1 10.0.0.2", lookupTimeout,
		},
		"none answers": {
			&dnsServers{zones: map[string]zone{first: private, second: public}, ignored: map[string]dnsmessage.Type{first: 0, second: 0}},
			name, "i/o timeout", "10.0.0.1 10.0.0.2 10.0.0.1 10.0.0.2", 4 * lookupTimeout,
		},
		"none is reachable": {&dnsServers{}, name, "connection refused", "", 0},
	} {
		t.Run(title, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				servers := []netip.Addr{netip.MustParseAddr(first), netip.MustParseAddr(second), netip.MustParseAddr(third)}
				if title == "none answers" {
					servers = servers[:2]
				}
				start := time.Now()
				addresses, err := nameServers{servers, test.servers.dial}.lookUp(t.Context(), test.name)
				got := fmt.Sprint(addresses)
				if details := (*net.DNSError)(nil); errors.As(err, &details) {
					got = details.Err
				}
				if got != test.want {
					t.Errorf("got %s (%v), want %s", got, err, test.want)
				}
				if duration := time.Since(start); duration != test.takes {
					t.Errorf("the lookup has taken %v, want %v", duration, test.takes)
				}
				time.Sleep(lookupTimeout) // The resolver ends its goroutines later.
				var asked []string
				for query := range slices.Chunk(test.servers.recorded(), 2) { // one for each IP version
					slices.Sort(query)
					server, _, _ := strings.Cut(query[0], " ")
					name := strings.TrimSuffix(test.name, ".") + "."
					if want := []string{server + " A " + name, server + " AAAA " + name}; !slices.Equal(query, want) {
						t.Errorf("got the queries %q, want %q", query, want)
					}
					asked = append(asked, server)
				}
				if got := strings.Join(asked, " "); got != test.queries {
					t.Errorf("the servers %s have been asked, want %s", got, test.queries)
				}
			})
		})
	}

	t.Run("end of the session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			servers := &dnsServers{zones: map[string]zone{first: private}, ignored: map[string]dnsmessage.Type{first: 0}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			start := time.Now()
			_, err := nameServers{[]netip.Addr{netip.MustParseAddr(first)}, servers.dial}.lookUp(ctx, name)
			if duration := time.Since(start); err == nil || duration != time.Second {
				t.Errorf("got the error %v after %v", err, duration)
			}
			time.Sleep(lookupTimeout)
		})
	})
}
