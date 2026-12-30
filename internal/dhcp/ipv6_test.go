package dhcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/network"
)

func parseHex(t testing.TB, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAdvertisement(t *testing.T) {
	link := &network.Interface{Index: 7, HardwareAddr: hardwareOf(1), MTU: 1400}
	r := &router{link: link, prefix: netip.MustParsePrefix("fd70:616c:6c69::1/64")}
	const (
		sameParts = "01 01 020000000001  05 01 0000 00000578  "
		dnsParts  = "2001:db8::53 fd70:616c:6c69::1"
	)
	for _, test := range []struct {
		name string
		dns  string
		end  bool
		want string
	}{
		{"without DNS servers", "", false,
			"86 00 0000 40 40 0708 00000000 00000000  " + sameParts + "03 04 40 c0 00001518 00000a8c 00000000 fd70616c6c6900000000000000000000"},
		{"with DNS servers", dnsParts, false,
			"86 00 0000 40 40 0708 00000000 00000000  " + sameParts + "03 04 40 c0 00001518 00000a8c 00000000 fd70616c6c6900000000000000000000" +
				"19 05 0000 00000708 20010db8000000000000000000000053 fd70616c6c6900000000000000000001"},
		{"end", dnsParts, true,
			"86 00 0000 40 40 0000 00000000 00000000  " + sameParts + "03 04 40 c0 00000000 00000000 00000000 fd70616c6c6900000000000000000000" +
				"19 05 0000 00000000 20010db8000000000000000000000053 fd70616c6c6900000000000000000001"},
	} {
		r.dns = nil
		for _, server := range strings.Fields(test.dns) {
			r.dns = append(r.dns, netip.MustParseAddr(server))
		}
		if got, want := r.advertisement(test.end), parseHex(t, test.want); !bytes.Equal(got, want) {
			t.Errorf("%s: got\n%x, want\n%x", test.name, got, want)
		}
	}
}

func TestIsSolicitation(t *testing.T) {
	for _, test := range []struct {
		name, message string
		hopLimit      int
		want          bool
	}{
		{"without options", "85 00 1234 00000000", 255, true},
		{"with a hardware address", "85 00 1234 00000000 01 01 020000000001", 255, true},
		{"with several options", "85 00 1234 00000000 01 01 020000000001 0e 02 0000000000000000000000000000", 255, true},
		{"from another network", "85 00 1234 00000000", 254, false},
		{"unknown code", "85 01 1234 00000000", 255, false},
		{"neighbor solicitation", "87 00 1234 00000000 fd70616c6c6900000000000000000001", 255, false},
		{"router advertisement", "86 00 1234 00000000", 255, false},
		{"incomplete", "85 00 1234 000000", 255, false},
		{"incomplete option", "85 00 1234 00000000 01 01 0200000000", 255, false},
		{"incomplete second unit", "85 00 1234 00000000 01 02 020000000001", 255, false},
		{"endless options", "85 00 1234 00000000 01 00 020000000001", 255, false},
		{"empty", "", 255, false},
	} {
		if got := isSolicitation(parseHex(t, test.message), test.hopLimit); got != test.want {
			t.Errorf("%s: got %v", test.name, got)
		}
	}
}

// solicitation is a message that a router receives in a test.
type solicitation struct {
	from     string
	hopLimit int
	err      error
}

// lan6 is the network of a router in a test.
type lan6 struct {
	start     time.Time
	questions chan solicitation
	// unreachable is a machine to which the router cannot send anything.
	unreachable string

	mutex sync.Mutex
	sent  []string
}

func (l *lan6) ReadFrom(message []byte) (int, *ipv6.ControlMessage, net.Addr, error) {
	question := <-l.questions
	size := copy(message, "\x85\x00\x00\x00\x00\x00\x00\x00")
	from := &net.IPAddr{IP: net.ParseIP(question.from), Zone: "br0"}
	return size, &ipv6.ControlMessage{HopLimit: question.hopLimit}, from, question.err
}

func (l *lan6) WriteBatch(messages []ipv6.Message, flags int) (int, error) {
	if len(messages) != 1 || flags != unix.MSG_DONTWAIT {
		return 0, errors.New("the router could have to wait")
	}
	message := messages[0]
	if message.Addr.String() == l.unreachable {
		return 0, errors.New("a problem")
	}
	var control ipv6.ControlMessage
	if err := control.Parse(message.OOB); err != nil {
		return 0, err
	}
	l.mutex.Lock()
	defer l.mutex.Unlock()
	// Parse is made for the receiver, so it calls the address of the router the destination.
	l.sent = append(l.sent, fmt.Sprintf("%v: to %s from %s at %d with the hop limit %d, valid for %d s", time.Since(l.start),
		message.Addr, control.Dst, control.IfIndex, control.HopLimit, binary.BigEndian.Uint16(message.Buffers[0][6:])))
	return 1, nil
}

// advertisements returns what the router has sent.
func (l *lan6) advertisements() []string {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return slices.Clone(l.sent)
}

// linkLocal returns the address of the router, which it only gets after a moment.
func (l *lan6) linkLocal() (netip.Addr, error) {
	if time.Since(l.start) < 120*time.Millisecond {
		return netip.Addr{}, nil
	}
	return netip.MustParseAddr("fe80::1"), nil
}

// TestRouter checks when a router sends advertisements.
func TestRouter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &lan6{start: time.Now(), questions: make(chan solicitation), unreachable: "fe80::3"}
		r := &router{
			link: &network.Interface{Index: 7, HardwareAddr: hardwareOf(1), MTU: 1400}, linkLocal: l.linkLocal,
			prefix: netip.MustParsePrefix("fd70:616c:6c69::1/64"), conn: l, solicited: make(chan struct{}, 1),
		}
		ctx, end := context.WithCancel(t.Context())
		var routines sync.WaitGroup
		routines.Go(func() { r.advertise(ctx) })
		routines.Go(func() { r.serve(ctx) })
		stop := sync.OnceFunc(func() {
			end()
			close(l.questions)
			routines.Wait()
		})
		defer stop()
		wait := func(until time.Duration) { time.Sleep(time.Until(l.start.Add(until))) }
		for _, question := range []struct {
			time time.Duration
			solicitation
		}{
			{time.Second, solicitation{"fe80::2", 255, nil}},
			{2 * time.Second, solicitation{"::", 255, nil}},
			{2500 * time.Millisecond, solicitation{"::", 255, nil}},
			{10 * time.Second, solicitation{"fe80::2", 254, nil}},
			{11 * time.Second, solicitation{"::", 254, nil}},
			{25 * time.Second, solicitation{"::", 255, nil}},
			{26 * time.Second, solicitation{"fe80::3", 255, nil}},
			{32 * time.Second, solicitation{"2001:db8::2", 255, nil}},
			{40 * time.Second, solicitation{"", 0, errors.New("a problem")}},
			{40500 * time.Millisecond, solicitation{"fe80::4", 255, nil}},
		} {
			wait(question.time)
			select {
			case l.questions <- question.solicitation:
			case <-time.After(time.Minute):
				t.Fatal("The router does not receive messages any more.")
			}
		}
		const others = " from fe80::1 at 7 with the hop limit 255, valid for "
		want := []string{
			"150ms: to ff02::1" + others + "1800 s",
			"1s: to fe80::2" + others + "1800 s", // The machine does not have to wait.
			"3.15s: to ff02::1" + others + "1800 s",
			"19.15s: to ff02::1" + others + "1800 s",
			"25s: to ff02::1" + others + "1800 s",
			"28s: to ff02::1" + others + "1800 s",
			"32s: to ff02::1" + others + "1800 s",
			"41s: to fe80::4" + others + "1800 s", // The router waits a second after an error.
		}
		wait(32*time.Second + minInterval - 1)
		synctest.Wait()
		if got := l.advertisements(); !slices.Equal(got, want) {
			t.Fatalf("got the advertisements\n%s", strings.Join(got, "\n"))
		}
		wait(32*time.Second + maxInterval)
		synctest.Wait()
		sent := len(l.advertisements())
		if sent <= len(want) {
			t.Error("The router does not send any further advertisements.")
		}
		stop()
		last := time.Since(l.start).String() + ": to ff02::1" + others + "0 s"
		if got := l.advertisements()[sent:]; !slices.Equal(got, []string{last}) {
			t.Errorf("at the end, got the advertisements\n%s", strings.Join(got, "\n"))
		}
	})
}

func TestNextInterval(t *testing.T) {
	different := make(map[time.Duration]bool)
	for count := 1; count < 100; count++ {
		interval := nextInterval(count)
		different[interval] = true
		if count < 3 && interval != 16*time.Second || count >= 3 && (interval < 200*time.Second || interval >= 600*time.Second) {
			t.Errorf("The interval after %d advertisements is %v.", count, interval)
		}
	}
	if len(different) < 50 {
		t.Errorf("There are only %d different intervals.", len(different))
	}
}

func TestInformationRequest(t *testing.T) {
	const (
		// The options of a typical client: its identifier, those that it wants to know, and the time that has elapsed
		client   = "0001 000a 00030001020000000002  0006 0004 0017 0018  0008 0002 0000"
		identity = "0001 000a 00030001020000000002  0002 000a 00030001020000000001"
		servers  = "0017 0010 20010db8000000000000000000000053"
	)
	dns := []netip.Addr{netip.MustParseAddr("2001:db8::53")}
	for _, test := range []struct {
		name    string
		dns     []netip.Addr
		message string
		want    string
	}{
		{"typical", dns, "0b 123456 " + client, "07 123456" + identity + servers},
		{"without an identifier", dns, "0b 123456", "07 123456 0002 000a 00030001020000000001" + servers},
		{"without DNS servers", nil, "0b 123456" + client, "07 123456" + identity},
		{"two DNS servers", append(dns, netip.MustParseAddr("fd70:616c:6c69::1")), "0b 123456" + client,
			"07 123456" + identity + "0017 0020 20010db8000000000000000000000053 fd70616c6c6900000000000000000001"},
		{"for this server", dns, "0b 123456" + client + "0002 000a 00030001020000000001", "07 123456" + identity + servers},
		{"for another server", dns, "0b 123456" + client + "0002 000a 00030001020000000003", ""},
		{"question for an address", dns, "0b 123456" + client + "0003 000c 000000010000000000000000", ""},
		{"question for a temporary address", dns, "0b 123456" + client + "0004 0004 00000001", ""},
		{"question for a network", dns, "0b 123456" + client + "0019 000c 000000010000000000000000", ""},
		{"solicit", dns, "01 123456" + client, ""},
		{"reply", dns, "07 123456" + client, ""},
		{"from a relay", dns, "0c 00 20010db8000000000000000000000000 fe800000000000000000000000000000 0009 0004 0b123456", ""},
		{"incomplete option", dns, "0b 123456 0001 000a 0003000102000000", ""},
		{"incomplete length", dns, "0b 123456 0001 00", ""},
		{"incomplete header", dns, "0b 1234", ""},
		{"empty", dns, "", ""},
	} {
		s := &server6{id: serverID(hardwareOf(1)), dns: test.dns}
		if got, want := s.answer(parseHex(t, test.message)), parseHex(t, test.want); !bytes.Equal(got, want) {
			t.Errorf("%s: got\n%x, want\n%x", test.name, got, want)
		}
	}
}

func FuzzIPv6Messages(f *testing.F) {
	f.Add(parseHex(f, "85 00 1234 00000000 01 01 020000000001"))
	f.Add(parseHex(f, "0b 123456 0001 000a 00030001020000000002  0006 0004 0017 0018  0008 0002 0000"))
	f.Fuzz(func(t *testing.T, data []byte) {
		isSolicitation(data, 255)
		(&server6{id: serverID(hardwareOf(1))}).answer(data)
	})
}
