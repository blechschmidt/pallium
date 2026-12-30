package integration

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/dhcp"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// TestDHCP checks how pallium configures the machines at a bridge, and how it treats their addresses. TestBridge checks
// whether they can use the session.
func TestDHCP(t *testing.T) {
	t.Run("clients", testDHCPClients)
	t.Run("router", testRouter)
	t.Run("address_in_use", testAddressInUse)
	t.Run("wrong_address", testWrongAddress)
	t.Run("busy_server", testBusyServer)
	t.Run("silent_machines", testSilentMachines)
	t.Run("end", testDHCPEnd)
	t.Run("errors", testDHCPErrors)
}

// lan is the network at a bridge. It consists of the last set of a session and a switch for the machines.
type lan struct {
	link  network.Link
	hub   host
	ports int
}

func newLAN(t *testing.T) *lan {
	t.Helper()
	set, hub := createSet(t, netns.Config{}), createSet(t, netns.Config{})
	l := &lan{hub: inSet(hub), link: network.Link{
		Outer: network.End{Space: set, Name: bridgeName}, Inner: network.End{Space: hub, Name: "uplink"},
		Networks: prefixes("10.112.108.0/28", "fd70:616c:6c69::/64"),
	}}
	if err := network.Connect(l.link, network.Filter{}); err != nil {
		t.Fatal(err)
	}
	l.hub.shell(t, "ip link add switch type bridge; ip link set switch up; ip link set uplink master switch")
	return l
}

// serve configures the machines until the returned function is called.
func (l *lan) serve(t *testing.T) (end func()) {
	t.Helper()
	cleanup := &sysutil.Cleanup{}
	end = func() {
		t.Helper()
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(end)
	if err := dhcp.Start(dhcp.Config{Link: l.link, DNS: []netip.Addr{
		netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53"),
	}}, cleanup); err != nil {
		t.Fatal(err)
	}
	return end
}

// newMachine connects a new machine with the switch.
func (l *lan) newMachine(t *testing.T) machine {
	t.Helper()
	m := newMachine(t)
	l.ports++
	port := fmt.Sprintf("port%d", l.ports)
	cable(t, l.hub, port, m, "eth0")
	l.hub.shell(t, "ip link set "+port+" master switch up")
	return m
}

// testDHCPClients checks that the programs that systems use for DHCP understand pallium. TestBridge uses another one.
func testDHCPClients(t *testing.T) {
	l := newLAN(t)
	l.serve(t)
	for _, client := range []struct {
		name string
		// script configures the interface eth0, and prints the DNS servers.
		script string
	}{
		{"busybox", `
			cat > script <<-'END'
				#!/bin/sh
				case $1 in
				bound) ip address add "$ip/$mask" dev "$interface"; ip route add default via "$router"; echo "$dns" ;;
				renew) echo "$dns" ;;
				esac
			END
			chmod +x script
			ip link set eth0 up
			busybox udhcpc -i eth0 -n -q -s $PWD/script 2> /dev/null
			until ip -6 address show dev eth0 -tentative | grep -q 'scope link'; do sleep 0.1; done
			busybox udhcpc6 -i eth0 -n -q -l -s $PWD/script 2> /dev/null`},
		{"dhcpcd", `
			mount -t tmpfs none /run; mkdir -p /var/lib/dhcpcd; mount -t tmpfs none /var/lib/dhcpcd
			printf '#!/bin/sh\necho $new_domain_name_servers $new_dhcp6_name_servers $nd1_rdnss1_servers >> ` + "%s" + `\n' $PWD/dns > script
			chmod +x script; touch dns; chmod a+w dns; chmod a+x .
			dhcpcd --noarp --waitip=4 --waitip=6 --script $PWD/script eth0 > log 2>&1 || cat log
			for server in 192.0.2.53 2001:db8::53; do until grep -q "$server" dns; do sleep 0.1; done; done; cat dns`},
		{"systemd-networkd", `
			mount -t tmpfs -o mode=755 none /run; mkdir -p /run/systemd/network /run/udev/data
			for name in netif netif/leases netif/links netif/lldp; do install -d -o systemd-network -g systemd-network /run/systemd/$name; done
			mount -t sysfs sysfs /sys; index=$(cat /sys/class/net/eth0/ifindex)
			echo I:1 > /run/udev/data/n$index # as if udev had initialized the interface
			mount -t tmpfs -o mode=755 none /etc/systemd/network
			printf '[Match]\nName=eth0\n[Network]\nDHCP=yes\n' > /etc/systemd/network/eth0.network
			/usr/lib/systemd/systemd-networkd > log 2>&1 &
			state=/run/systemd/netif/links/$index
			for server in 192.0.2.53 2001:db8::53; do until grep -qs "^DNS=.*$server" $state; do sleep 0.1; done; done
			sed -n s/^DNS=//p $state`}, // At its end, it would remove the addresses.
	} {
		m := l.newMachine(t)
		t.Run(client.name, func(t *testing.T) {
			t.Parallel()
			servers := strings.Fields(m.shell(t, "cd "+t.TempDir()+"\n"+client.script))
			found := make(map[string]bool)
			for _, server := range servers {
				if address, err := netip.ParseAddr(server); err == nil {
					found[address.String()] = true
				}
			}
			if !found["192.0.2.53"] || !found["2001:db8::53"] || len(found) != 2 {
				t.Errorf("got the DNS servers %v", servers)
			}
			m.waitForIPv6(t)
			out := m.shell(t, "ip -4 -oneline address show dev eth0; ip -4 route show default")
			if !regexp.MustCompile(`inet 10\.112\.108\.([3-9]|1[0-4])/28 `).MatchString(out) ||
				!strings.Contains(out, "default via 10.112.108.1 dev eth0") {
				t.Errorf("The IPv4 configuration is wrong:\n%s", out)
			}
		})
	}
}

// testRouter checks that machines get an IPv6 address no matter whether they ask for it.
func testRouter(t *testing.T) {
	l := newLAN(t)
	quiet, impatient := l.newMachine(t), l.newMachine(t)
	// The first one is already at the bridge when the session starts, and has given up asking.
	quiet.shell(t, "echo 0 > /proc/sys/net/ipv6/conf/eth0/router_solicitations; ip link set eth0 up")
	l.serve(t)
	quiet.waitForIPv6(t)
	// The second one only receives the answer to its question.
	impatient.shell(t, `nft 'table ip6 filter { chain input { type filter hook input priority 0; ip6 daddr ff02::1 drop; }; }'
		ip link set eth0 up`)
	impatient.waitForIPv6(t)
}

// ask uses a DHCP client to get an address, preferably the wanted one, and assigns it to the machine.
func (m machine) ask(t *testing.T, wanted string) string {
	t.Helper()
	return m.shell(t, `cd `+t.TempDir()+`
		printf '#!/bin/sh\n[ "$1" != bound ] || { ip address replace "$ip/$mask" dev "$interface"; echo "$ip"; }\n' > script
		chmod +x script; ip link set eth0 up
		busybox udhcpc -i eth0 -n -q -s $PWD/script -r `+wanted+` 2> log || cat log`)
}

// testAddressInUse checks that nobody gets the address of a machine that has got its lease in an earlier session.
func testAddressInUse(t *testing.T) {
	const address = "10.112.108.7"
	l := newLAN(t)
	end := l.serve(t)
	first, second := l.newMachine(t), l.newMachine(t)
	if got := first.ask(t, address); got != address {
		t.Errorf("The first machine has got %q.", got)
	}
	end()
	l.serve(t)
	other := second.ask(t, address)
	if other == address || !strings.HasPrefix(other, "10.112.108.") {
		t.Errorf("The second machine has got %q.", other)
	}
	if got := first.ask(t, address); got != address {
		t.Errorf("The first machine has got the address %q instead of its former one.", got)
	}
	if got := second.ask(t, address); got != other {
		t.Errorf("The second machine has got the address %q instead of its former one, %s.", got, other)
	}
	first.shell(t, "ping -q -c 1 -W 20 "+other)
}

// testWrongAddress checks that a machine that moves from another network to the bridge does not have to wait until it
// notices that its address does not fit.
func testWrongAddress(t *testing.T) {
	l := newLAN(t)
	l.serve(t)
	out := l.newMachine(t).shell(t, `cd `+t.TempDir()+`; cp "$(command -v dhclient)" client
		cat > leases <<-'END'
			lease {
			  interface "eth0";
			  fixed-address 192.168.1.5;
			  option subnet-mask 255.255.255.0;
			  option dhcp-lease-time 43200;
			  option dhcp-message-type 5;
			  option dhcp-server-identifier 192.168.1.1;
			  renew never;
			  rebind never;
			  expire never;
			}
		END
		printf '#!/bin/sh\ncase $reason in PREINIT) ip link set "$interface" up ;; esac\n' > script; chmod +x script
		./client -4 -1 -v -sf $PWD/script -lf $PWD/leases -pf $PWD/pid eth0 2>&1 | grep -E '^(DHCP|bound)'
		kill $(cat pid)`)
	want := regexp.MustCompile(`^DHCPREQUEST for 192\.168\.1\.5 .*
DHCPNAK from 10\.112\.108\.1 .*
DHCPDISCOVER .*
DHCPOFFER of (10\.112\.108\.\d+) from 10\.112\.108\.1
DHCPREQUEST .*
DHCPACK of (10\.112\.108\.\d+) from 10\.112\.108\.1 .*
bound to (10\.112\.108\.\d+) `)
	if !want.MatchString(out) {
		t.Errorf("got the output\n%s", out)
	}
}

// testBusyServer checks that a machine gets an address although another one asks for others all the time, which do not
// belong to anybody. The server has to find that out for each of them.
func testBusyServer(t *testing.T) {
	l := newLAN(t)
	l.serve(t)
	busy, other := l.newMachine(t), l.newMachine(t)
	busy.shell(t, "ip link set eth0 up")
	conn, err := network.End{Space: busy.set, Name: "eth0"}.ListenPacket("udp4", "0.0.0.0:68")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		request := make([]byte, 240)
		request[0], request[1], request[2] = 1, 1, 6 // a message of a client with an Ethernet address
		copy(request[28:], []byte{2, 0, 0, 0, 0, 1})
		copy(request[236:], []byte{99, 130, 83, 99}) // The options follow.
		for i := byte(0); ; i++ {
			wanted := []byte{53, 1, 3, 50, 4, 10, 112, 108, 7 + i%2, 255}
			if _, err := conn.WriteTo(append(request, wanted...), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	time.Sleep(3 * time.Second)
	if got := other.ask(t, "10.112.108.12"); got != "10.112.108.12" {
		t.Errorf("The other machine has got %q.", got)
	}
	select {
	case <-ended:
		t.Error("The first machine has not sent its messages.")
	default:
	}
	conn.Close()
	<-ended
}

// testSilentMachines checks that packets for machines that do not answer do not delay those for others.
func testSilentMachines(t *testing.T) {
	l := newLAN(t)
	conn, err := l.link.Outer.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start, lost := time.Now(), 0
	for i := range 3000 {
		address := netip.AddrFrom4([4]byte{10, 112, 108, byte(12 + i%3)})
		if err := relay.Send(conn.(*net.UDPConn), make([]byte, 1000), netip.AddrPortFrom(address, 9)); errors.Is(err, unix.EAGAIN) {
			lost++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	// The kernel looks for each machine for three seconds.
	if duration := time.Since(start); lost == 0 || duration > 2*time.Second {
		t.Errorf("Sending the packets has taken %v, and %d were lost.", duration, lost)
	}
}

// testDHCPEnd checks that the machines do not try to use a bridge that does not exist any more.
func testDHCPEnd(t *testing.T) {
	l := newLAN(t)
	end := l.serve(t)
	m := l.newMachine(t)
	m.shell(t, "ip link set eth0 up")
	m.waitForIPv6(t)
	end()
	eventually(t, func() error {
		out := m.shell(t, "ip -6 route show default; ip -6 address show dev eth0 scope global -deprecated")
		if out != "" {
			return fmt.Errorf("the machine still uses the bridge:\n%s", out)
		}
		return nil
	})
}

func testDHCPErrors(t *testing.T) {
	l := newLAN(t)
	for port, want := range map[string]string{
		"0.0.0.0:67": "listen udp4 0.0.0.0:67: bind: address already in use",
		"[::]:547":   "listen udp6 [::]:547: bind: address already in use",
	} {
		var conn net.PacketConn
		err := l.link.Outer.Space.Do(func() (err error) {
			conn, err = net.ListenPacket("udp", port)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		cleanup := &sysutil.Cleanup{}
		err = dhcp.Start(dhcp.Config{Link: l.link}, cleanup)
		if err == nil || err.Error() != "cannot start the DHCP server: "+want {
			t.Errorf("%s: got the error %v", port, err)
		}
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		conn.Close()
	}
	l.serve(t) // Nothing remains that could prevent the next attempt.
}
