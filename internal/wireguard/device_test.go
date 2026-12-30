package wireguard

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// decode calls the functions for the attributes of the given types. Any other attribute is an error.
func decode(t *testing.T, data []byte, handlers map[uint16]func(*netlink.AttributeDecoder)) {
	t.Helper()
	decoder, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		t.Fatal(err)
	}
	for decoder.Next() {
		handler := handlers[decoder.Type()]
		if handler == nil {
			t.Fatalf("there is an unexpected attribute of type %d", decoder.Type())
		}
		handler(decoder)
	}
	if err := decoder.Err(); err != nil {
		t.Fatal(err)
	}
}

// TestMessages checks the messages for the kernel. An integration test checks that the kernel understands them.
func TestMessages(t *testing.T) {
	private, _ := key(1)
	public, _ := key(2)
	preshared, _ := key(3)
	var many []netip.Prefix
	for i := range 2*networksPerMessage + 1 {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{20, byte(i >> 8), byte(i), 0}), 24))
	}
	device := Device{PrivateKey: private, ListenPort: 1234, Mark: 5, Peers: []Peer{
		{PublicKey: public, PresharedKey: preshared, Endpoint: netip.MustParseAddrPort("192.0.2.1:258"), Keepalive: 25, AllowedIPs: many},
		{PublicKey: private, Endpoint: netip.MustParseAddrPort("[2001:db8::1]:258"), AllowedIPs: prefixes("::/0", "2001:db8::/32")},
		{PublicKey: preshared},
	}}
	messages, err := device.messages("wg0")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1+3+1+1 {
		t.Fatalf("got %d messages", len(messages))
	}

	name := func(d *netlink.AttributeDecoder) {
		if got := d.String(); got != "wg0" {
			t.Errorf("got a message for the interface %q", got)
		}
	}
	var gotKey []byte
	var gotPort uint16
	var gotMark uint32
	decode(t, messages[0], map[uint16]func(*netlink.AttributeDecoder){
		unix.WGDEVICE_A_IFNAME: name, unix.WGDEVICE_A_PRIVATE_KEY: func(d *netlink.AttributeDecoder) { gotKey = d.Bytes() },
		unix.WGDEVICE_A_LISTEN_PORT: func(d *netlink.AttributeDecoder) { gotPort = d.Uint16() },
		unix.WGDEVICE_A_FWMARK:      func(d *netlink.AttributeDecoder) { gotMark = d.Uint32() },
	})
	if !slices.Equal(gotKey, private[:]) || gotPort != 1234 || gotMark != 5 {
		t.Errorf("got the key %v, the port %d and the mark %d", gotKey, gotPort, gotMark)
	}

	// The peers that the kernel sees, in the order of their first message.
	var peers []Peer
	endpoints := make(map[Key]string)
	for _, message := range messages[1:] {
		var peer Peer
		endpoint := ""
		nested := func(d *netlink.AttributeDecoder, handle func([]byte)) {
			if d.TypeFlags()&netlink.Nested == 0 {
				t.Error("the flag for nested attributes is missing")
			}
			handle(d.Bytes())
		}
		network := func(d *netlink.AttributeDecoder) {
			nested(d, func(data []byte) {
				var family uint16
				var address netip.Addr
				var bits uint8
				decode(t, data, map[uint16]func(*netlink.AttributeDecoder){
					unix.WGALLOWEDIP_A_FAMILY:    func(d *netlink.AttributeDecoder) { family = d.Uint16() },
					unix.WGALLOWEDIP_A_IPADDR:    func(d *netlink.AttributeDecoder) { address, _ = netip.AddrFromSlice(d.Bytes()) },
					unix.WGALLOWEDIP_A_CIDR_MASK: func(d *netlink.AttributeDecoder) { bits = d.Uint8() },
				})
				if want := map[bool]uint16{true: unix.AF_INET, false: unix.AF_INET6}[address.Is4()]; family != want {
					t.Errorf("got the family %d for %s", family, address)
				}
				peer.AllowedIPs = append(peer.AllowedIPs, netip.PrefixFrom(address, int(bits)))
			})
		}
		decode(t, message, map[uint16]func(*netlink.AttributeDecoder){
			unix.WGDEVICE_A_IFNAME: name,
			unix.WGDEVICE_A_PEERS: func(d *netlink.AttributeDecoder) {
				nested(d, func(data []byte) {
					decode(t, data, map[uint16]func(*netlink.AttributeDecoder){0: func(d *netlink.AttributeDecoder) {
						nested(d, func(data []byte) {
							decode(t, data, map[uint16]func(*netlink.AttributeDecoder){
								unix.WGPEER_A_PUBLIC_KEY:                    func(d *netlink.AttributeDecoder) { peer.PublicKey = Key(d.Bytes()) },
								unix.WGPEER_A_PRESHARED_KEY:                 func(d *netlink.AttributeDecoder) { peer.PresharedKey = Key(d.Bytes()) },
								unix.WGPEER_A_ENDPOINT:                      func(d *netlink.AttributeDecoder) { endpoint = fmt.Sprintf("%x", d.Bytes()[2:]) },
								unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: func(d *netlink.AttributeDecoder) { peer.Keepalive = d.Uint16() },
								unix.WGPEER_A_ALLOWEDIPS: func(d *netlink.AttributeDecoder) {
									if d.Len() == 0 {
										return
									}
									nested(d, func(data []byte) {
										handlers := make(map[uint16]func(*netlink.AttributeDecoder))
										for i := range networksPerMessage {
											handlers[uint16(i)] = network
										}
										decode(t, data, handlers)
									})
								},
							})
						})
					}})
				})
			},
		})
		if last := len(peers) - 1; last >= 0 && peers[last].PublicKey == peer.PublicKey {
			peers[last].AllowedIPs = append(peers[last].AllowedIPs, peer.AllowedIPs...)
		} else {
			peers = append(peers, peer)
		}
		endpoints[peer.PublicKey] = endpoint
	}
	for i, want := range device.Peers {
		got := peers[i]
		if got.PublicKey != want.PublicKey || got.PresharedKey != want.PresharedKey || got.Keepalive != want.Keepalive || !slices.Equal(got.AllowedIPs, want.AllowedIPs) {
			t.Errorf("peer %d: got %+v, want %+v", i, got, want)
		}
	}
	for peer, want := range map[Key]string{
		public:    "0102" + "c0000201" + "0000000000000000",
		private:   "0102" + "00000000" + "20010db8000000000000000000000001" + "00000000",
		preshared: "",
	} {
		if got := endpoints[peer]; got != want {
			t.Errorf("got the endpoint %q, want %q", got, want)
		}
	}
}
