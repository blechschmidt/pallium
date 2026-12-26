package services

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
)

const (
	wireGuardPort      = 51820
	wireGuardInterface = "wg0"
)

// The networks of the WireGuard peers. The server has the first address of each.
var (
	wireGuardNetwork  = netip.MustParsePrefix("10.50.0.0/24")
	wireGuardNetwork6 = netip.MustParsePrefix("fd50::/64")
)

// WireGuardServer is a WireGuard peer. The others use the internet with the addresses of its machine.
type WireGuardServer struct {
	Addresses
	Port uint16 `json:"port"`
	// ConfigFile is the configuration of the client in the format of wg-quick. Every user can read it. The client routes
	// all traffic through the VPN and has an IPv4 and an IPv6 address.
	ConfigFile string `json:"config_file"`
	// MinimalConfigFile is a configuration of the client with a different key. It only contains the settings that are
	// necessary, so there is neither a preshared key nor a DNS server.
	MinimalConfigFile string `json:"minimal_config_file"`
	// DNS has the addresses of a DNS server that can only be reached through the VPN. The configuration contains them.
	DNS Addresses `json:"dns"`

	machine   *Machine
	publicKey string

	mu   sync.Mutex
	last Addresses // that a peer has got
}

func newWireGuardServer() *WireGuardServer {
	server := firstAddresses(wireGuardNetwork, wireGuardNetwork6)
	return &WireGuardServer{Addresses: wireGuardAddresses, Port: wireGuardPort, DNS: server, last: server}
}

func (s *WireGuardServer) start(ctx context.Context, l *Lab) error {
	var err error
	if s.machine, err = l.addServer("wireguard", s.Addresses); err != nil {
		return err
	}
	if err := s.machine.masquerade(ctx); err != nil {
		return err
	}
	err = s.machine.Do(func() error {
		link := &netlink.Wireguard{LinkAttrs: newLinkAttributes(wireGuardInterface)}
		if err := netlink.LinkAdd(link); err != nil {
			return fmt.Errorf("cannot create a WireGuard interface: %w", err)
		}
		return configureInterface(wireGuardInterface, s.DNS)
	})
	if err != nil {
		return err
	}
	privateKey, publicKey, err := newWireGuardKey()
	if err != nil {
		return err
	}
	s.publicKey = publicKey
	// Since the kernel implements the protocol, the server is ready when this command has ended.
	config := fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %d\n", privateKey, s.Port)
	if _, err := s.machine.run(ctx, config, "wg", "setconf", wireGuardInterface, "/dev/stdin"); err != nil {
		return err
	}
	if err := l.DNS.listen(ctx, s.machine, s.DNS.All()...); err != nil {
		return err
	}
	s.ConfigFile = s.configFile(l, l.Client)
	if err := s.prepareClient(l, l.Client); err != nil {
		return err
	}
	s.MinimalConfigFile = filepath.Join(l.directory, "wireguard", l.Client.Name+"-minimal.conf")
	return s.addPeer(s.MinimalConfigFile, false)
}

// newWireGuardKey returns a private key and its public key in the format of the program wg.
func newWireGuardKey() (private, public string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	encode := base64.StdEncoding.EncodeToString
	return encode(key.Bytes()), encode(key.PublicKey().Bytes()), nil
}

func (s *WireGuardServer) configFile(l *Lab, client *Machine) string {
	return filepath.Join(l.directory, "wireguard", client.Name+".conf")
}

// prepareClient gives the client a key and addresses of its own. If two clients had the same key, each would take away
// the connection from the other one.
func (s *WireGuardServer) prepareClient(l *Lab, client *Machine) error {
	return s.addPeer(s.configFile(l, client), true)
}

// addPeer adds a peer to the server and writes its configuration, either with all settings or only with the necessary ones.
func (s *WireGuardServer) addPeer(path string, complete bool) error {
	privateKey, publicKey, err := newWireGuardKey()
	if err != nil {
		return err
	}
	peer := s.nextAddresses()
	addresses := fmt.Sprintf("%s/32, %s/128", peer.IPv4, peer.IPv6)
	arguments := []string{"set", wireGuardInterface, "peer", publicKey, "allowed-ips", addresses}
	var sharedKey, optionalKey, optionalDNS string
	if complete {
		secret := make([]byte, 32)
		rand.Read(secret)
		sharedKey = base64.StdEncoding.EncodeToString(secret)
		arguments = append(arguments, "preshared-key", "/dev/stdin")
		optionalKey = "PresharedKey = " + sharedKey + "\n"
		optionalDNS = fmt.Sprintf("DNS = %s, %s\n", s.DNS.IPv4, s.DNS.IPv6)
	}
	if _, err := s.machine.run(context.Background(), sharedKey, "wg", arguments...); err != nil {
		return err
	}
	return replaceFile(path, "[Interface]\nPrivateKey = "+privateKey+"\nAddress = "+addresses+"\n"+optionalDNS+
		"\n[Peer]\nPublicKey = "+s.publicKey+"\n"+optionalKey+
		"Endpoint = "+netip.AddrPortFrom(s.IPv4, s.Port).String()+"\nAllowedIPs = 0.0.0.0/0, ::/0\n", 0o644)
}

// nextAddresses returns addresses that no other peer has.
func (s *WireGuardServer) nextAddresses() Addresses {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = Addresses{s.last.IPv4.Next(), s.last.IPv6.Next()}
	return s.last
}

func (s *WireGuardServer) check(ctx context.Context, l *Lab, client *Machine) error {
	config, err := os.ReadFile(s.configFile(l, client))
	if err != nil {
		return err
	}
	// This line would make wg-quick change the DNS server through D-Bus, and thus that of the whole system.
	lines := slices.DeleteFunc(strings.SplitAfter(string(config), "\n"), func(line string) bool {
		return strings.HasPrefix(line, "DNS")
	})
	// wg-quick gives the interface the name of the file.
	path, err := l.writeFile("wireguard/"+client.Name+"/"+wireGuardInterface+".conf", strings.Join(lines, ""), 0o600)
	if err != nil {
		return err
	}
	if _, err := client.run(ctx, "", "wg-quick", "up", path); err != nil {
		return err
	}
	return client.expectVPN(ctx, s.Addresses, s.DNS)
}
