package wireguard

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/blechschmidt/pallium/internal/netaddr"
)

// defaultPort is the port of a peer if the file does not contain any.
const defaultPort = 51820

// File is the content of a configuration file for wg-quick.
type File struct {
	Device
	// Addresses contains the addresses of the interface. The lengths of the prefixes are those of its networks.
	Addresses []netip.Prefix
	// DNS contains the DNS servers for all programs.
	DNS []netip.Addr
	// MTU is the size of the largest packet. If it is zero, the file does not contain any.
	MTU int
	// Ignored contains the names of those settings that only have a meaning for wg-quick itself, without duplicates.
	Ignored []string
}

// ReadFile reads a configuration file. The errors do not contain any keys.
func ReadFile(path string) (*File, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the WireGuard configuration: %w", err)
	}
	file, err := parseFile(string(content))
	if err != nil {
		return nil, fmt.Errorf("invalid WireGuard configuration in %s: %w", path, err)
	}
	return file, nil
}

// Networks returns all networks that occur in the file: those of the interface and behind the peers, the DNS servers, and the
// addresses of the peers, unless they are names.
func (f *File) Networks() []netip.Prefix {
	var networks []netip.Prefix
	for _, address := range f.Addresses {
		networks = append(networks, address.Masked())
	}
	for _, server := range f.DNS {
		networks = append(networks, netip.PrefixFrom(server, server.BitLen()))
	}
	for _, peer := range f.Peers {
		networks = append(networks, peer.AllowedIPs...)
		if address, err := netip.ParseAddr(peer.Host); err == nil {
			networks = append(networks, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	return networks
}

// setting applies the value of a setting.
type setting func(value string) error

// interfaceSettings returns the settings of the section [Interface] with their names in lowercase.
func (f *File) interfaceSettings() map[string]setting {
	settings := map[string]setting{
		"privatekey": set(&f.PrivateKey, ParseKey),
		"listenport": set(&f.ListenPort, parseNumber16),
		"fwmark":     set(&f.Mark, parseMark),
		"address":    extend(&f.Addresses, parseAddress),
		"mtu":        set(&f.MTU, parseMTU),
		"dns":        f.addServers,
	}
	for _, name := range []string{"Table", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig"} {
		settings[strings.ToLower(name)] = func(string) error {
			f.ignore(name)
			return nil
		}
	}
	return settings
}

// settings returns the settings of the section [Peer].
func (p *Peer) settings() map[string]setting {
	return map[string]setting{
		"publickey":           set(&p.PublicKey, ParseKey),
		"presharedkey":        set(&p.PresharedKey, ParseKey),
		"persistentkeepalive": set(&p.Keepalive, parseKeepalive),
		"allowedips":          extend(&p.AllowedIPs, parseNetwork),
		"endpoint": func(value string) (err error) {
			p.Host, p.Port, err = parseEndpoint(value)
			return err
		},
	}
}

// parseFile parses a configuration file.
func parseFile(content string) (*File, error) {
	f := &File{}
	var settings map[string]setting
	number, hasInterface := 0, false
	for line := range strings.Lines(strings.TrimPrefix(content, "\uFEFF")) {
		number++
		at := func(err error) error { return fmt.Errorf("line %d: %w", number, err) }
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		switch strings.ToLower(line) {
		case "":
			continue
		case "[interface]":
			hasInterface, settings = true, f.interfaceSettings()
			continue
		case "[peer]":
			f.Peers = append(f.Peers, Peer{})
			settings = f.Peers[len(f.Peers)-1].settings()
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		switch apply := settings[strings.ToLower(name)]; {
		case !ok || !isName(name):
			return nil, at(errors.New("this is neither a section nor a setting")) // The line can contain a key.
		case settings == nil:
			return nil, at(fmt.Errorf("the setting %q precedes the section [Interface]", name))
		case apply == nil:
			return nil, at(fmt.Errorf("the setting %q does not exist in this section", name))
		default:
			if err := apply(value); err != nil {
				return nil, at(fmt.Errorf("%s: %w", name, err))
			}
		}
	}
	if !hasInterface {
		return nil, errors.New("the section [Interface] is missing")
	}
	return f, f.check()
}

// isName says whether a text can be the name of a setting. In particular, it is not a key, which is longer.
func isName(text string) bool {
	return text != "" && len(text) <= 32 && !strings.ContainsFunc(text, func(r rune) bool {
		return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9')
	})
}

// check returns an error if something is missing without which there can be no connection.
func (f *File) check() error {
	switch {
	case f.PrivateKey == Key{}:
		return errors.New("the setting PrivateKey is missing")
	case len(f.Addresses) == 0:
		return errors.New("the setting Address is missing")
	case len(f.Peers) == 0:
		return errors.New("the section [Peer] is missing")
	case slices.ContainsFunc(f.Peers, func(p Peer) bool { return p.PublicKey == Key{} }):
		return errors.New("the setting PublicKey of a peer is missing")
	case !slices.ContainsFunc(f.Peers, func(p Peer) bool { return p.Host != "" }):
		return errors.New("no peer has the setting Endpoint, so there is no server to connect to")
	}
	return nil
}

// addServers adds DNS servers. Like wg-quick, it recognizes search domains by the fact that they are not addresses.
func (f *File) addServers(value string) error {
	for _, item := range split(value) {
		if server, err := netaddr.ParseAddress(item); err == nil {
			f.DNS = append(f.DNS, server)
		} else {
			f.ignore("the search domain " + item)
		}
	}
	return nil
}

func (f *File) ignore(name string) {
	if !slices.Contains(f.Ignored, name) {
		f.Ignored = append(f.Ignored, name)
	}
}

// set returns a setting of which only the last value counts.
func set[T any](target *T, parse func(string) (T, error)) setting {
	return func(value string) (err error) {
		*target, err = parse(value)
		return err
	}
}

// extend returns a setting whose value is a list. It can occur more than once.
func extend[T any](target *[]T, parse func(string) (T, error)) setting {
	return func(value string) error {
		for _, text := range split(value) {
			item, err := parse(text)
			if err != nil {
				return err
			}
			*target = append(*target, item)
		}
		return nil
	}
}

// split returns the items of a list.
func split(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(", \t", r) })
}

// parseAddress parses an address of the interface. Without the length of a prefix, it is the only one in its network.
func parseAddress(text string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix, nil
	}
	address, err := netaddr.ParseAddress(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address with an optional prefix length, such as 10.0.0.2/24", text)
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// parseNetwork parses a network. Like the kernel, it accepts any address of the network.
func parseNetwork(text string) (netip.Prefix, error) {
	network, err := parseAddress(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP network in CIDR notation, such as 10.0.0.0/8", text)
	}
	return network.Masked(), nil
}

// parseEndpoint parses the name or address of a peer with an optional port. Like wg, it takes what follows the last colon
// for the port, even if the brackets around an IPv6 address are missing.
func parseEndpoint(text string) (host string, port uint16, err error) {
	bracketed := strings.HasPrefix(text, "[")
	if i := strings.LastIndexByte(text, ':'); i >= 0 && !bracketed {
		_, notAddress := netaddr.ParseAddress(text[:i])
		if notAddress == nil || strings.Count(text, ":") == 1 {
			port, err := netaddr.ParsePort(text[i+1:])
			if err == nil && i == 0 {
				err = errors.New("the name or address of the peer is missing")
			}
			return text[:i], port, err
		}
	}
	endpoint, err := netaddr.ParseEndpoint(text)
	switch {
	case err == nil:
		port = endpoint.Port()
		if port == 0 {
			port = defaultPort
		}
		return endpoint.Addr().String(), port, nil
	case bracketed || strings.ContainsAny(text, ": \t") || text == "":
		return "", 0, fmt.Errorf("%q is neither a name nor an IP address with an optional port, such as 192.0.2.1:51820", text)
	default:
		return text, defaultPort, nil
	}
}

func parseNumber16(text string) (uint16, error) {
	number, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number between 0 and 65535", text)
	}
	return uint16(number), nil
}

func parseKeepalive(text string) (uint16, error) {
	if strings.EqualFold(text, "off") {
		return 0, nil
	}
	return parseNumber16(text)
}

func parseMark(text string) (uint32, error) {
	if strings.EqualFold(text, "off") {
		return 0, nil
	}
	mark, err := strconv.ParseUint(text, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("%q is not a mark, such as 0xca6c", text)
	}
	return uint32(mark), nil
}

// These are the smallest and the largest packets that IPv4 permits.
const minMTU, maxMTU = 68, 65535

func parseMTU(text string) (int, error) {
	mtu, err := strconv.Atoi(text)
	if err != nil || mtu < minMTU || mtu > maxMTU {
		return 0, fmt.Errorf("%q is not a number between %d and %d", text, minMTU, maxMTU)
	}
	return mtu, nil
}
