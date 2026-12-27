package services

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	torRelayPort     = 9001
	torDirectoryPort = 7000
	// torKeyBits is the size of the RSA keys that Tor uses for the identities of relays.
	torKeyBits = 1024
	// torVotingInterval is the time between two votes of the authorities, in seconds. The lab starts the first vote
	// itself, and few tests take so long that there is another one.
	torVotingInterval = 1800
	// torVotingDelay is the time that each of the two phases of a vote takes, in seconds. Tor does not allow less.
	torVotingDelay = 2
	// torVotingLead is the time between the decision to vote and the end of the vote, in seconds.
	torVotingLead = 2*torVotingDelay + 2
	// torDefaults is a file that Tor reads in addition to its normal configuration.
	torDefaults = "/etc/tor/torrc-defaults"
)

// TorNetwork is a private Tor network with three directory authorities, two other relays, an exit and an onion service.
//
// Every machine at home contains a file with default values for Tor, so that a Tor client without any configuration
// uses this network instead of the public one.
type TorNetwork struct {
	// Exit has the addresses from which clients of the network reach the internet.
	Exit Addresses `json:"exit"`
	// Entries are the addresses of the relays to which clients connect.
	Entries []Addresses `json:"entries"`
	// Onion is the name of an onion service. It is a web server like that of the lab. Since it cannot know the address of
	// its clients, it always sees 127.0.0.1.
	Onion string `json:"onion"`
	// ConfigFile contains the default values. Its path is the same on all machines at home.
	ConfigFile string `json:"config_file"`

	nodes []*torNode
	// authorities is the part of the configuration with which relays and clients find the authorities.
	authorities string
	web         *WebServer // the onion service
}

func newTorNetwork() *TorNetwork {
	n := &TorNetwork{Exit: torExitAddresses, Entries: torAddresses, ConfigFile: torDefaults, web: newWebServer()}
	roles := []torRole{torAuthority, torAuthority, torAuthority, torRelay, torRelay, torExit}
	for i, addresses := range torAddresses {
		n.nodes = append(n.nodes, &torNode{name: fmt.Sprintf("%s%d", roles[i], i+1), role: roles[i], addresses: addresses})
	}
	return n
}

type torRole string

const (
	torAuthority torRole = "authority"
	torRelay     torRole = "relay"
	torExit      torRole = "exit"
)

// A torNode is a relay.
type torNode struct {
	name        string
	role        torRole
	addresses   Addresses
	directory   string // with all files of the relay
	fingerprint string // identifies the relay
	daemon      *daemon
}

// start starts the network. Normally, it takes several voting intervals until a new network works. The lab makes the
// authorities vote as soon as they know all relays.
func (n *TorNetwork) start(ctx context.Context, l *Lab) error {
	addresses := append(slices.Clone(torAddresses), torOnionAddresses)
	m, err := l.addServer("tor", addresses...)
	if err != nil {
		return err
	}
	if err := n.writeConfigs(ctx, l); err != nil {
		return err
	}
	var startErr error
	for _, node := range n.nodes {
		node.daemon, err = startTor(l, m, node.name, node.directory)
		startErr = errors.Join(startErr, err)
	}
	if startErr != nil {
		return startErr
	}
	if err := n.vote(ctx, m); err != nil {
		return err
	}
	if err := n.startOnionService(ctx, l, m); err != nil {
		return err
	}
	return n.prepareClient(l, l.Client)
}

func startTor(l *Lab, m *Machine, name, directory string) (*daemon, error) {
	return l.startDaemon(m, "tor-"+name, "tor", "--defaults-torrc", "/dev/null", "-f", filepath.Join(directory, "torrc"))
}

// writeConfigs creates the keys and the configuration files of all relays.
func (n *TorNetwork) writeConfigs(ctx context.Context, l *Lab) error {
	keys := make([]func(context.Context) error, len(n.nodes))
	authorities := make([]string, len(n.nodes)) // lines of the configuration
	for i, node := range n.nodes {
		keys[i] = func(context.Context) (err error) {
			node.directory = filepath.Join(l.directory, "tor", node.name)
			authorities[i], err = node.createKeys()
			return err
		}
	}
	if err := inParallel(ctx, keys...); err != nil {
		return err
	}
	n.authorities = "TestingTorNetwork 1\n" + strings.Join(authorities, "")

	// Without measurements, the first consensus would contain a bandwidth of 0 for all relays, and clients could choose
	// any of them.
	bandwidths := fmt.Sprintf("%d\n", time.Now().Unix())
	for _, node := range n.nodes {
		bandwidths += fmt.Sprintf("node_id=$%s bw=1000 nick=%s\n", node.fingerprint, node.name)
	}
	bandwidthFile, err := l.writeFile("tor/bandwidths", bandwidths, 0o644)
	if err != nil {
		return err
	}
	resolvConf, err := l.writeFile("tor/resolv.conf", "nameserver "+l.DNS.Public.IPv4.String()+"\n", 0o644)
	if err != nil {
		return err
	}
	for _, node := range n.nodes {
		config := torConfig(node.directory) + n.authorities + node.config(bandwidthFile, resolvConf)
		if err := writeFile(filepath.Join(node.directory, "torrc"), config, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// torConfig returns the part of the configuration that is the same for relays and the onion service.
func torConfig(directory string) string {
	return "DataDirectory " + directory + "\n" +
		"ControlSocket " + filepath.Join(directory, "control") + "\n" +
		"SocksPort 0\n" +
		"Log notice stdout\n"
}

// createKeys creates the keys of the relay. For an authority, it returns the line with which others find it. Tor would
// create most keys itself, but larger ones for the authorities, and the configuration of all relays depends on them.
func (node *torNode) createKeys() (string, error) {
	directory := filepath.Join(node.directory, "keys")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(node.directory, 0o700); err != nil {
		return "", err
	}
	relay, err := newTorKey(filepath.Join(directory, "secret_id_key"))
	if err != nil {
		return "", err
	}
	node.fingerprint = torFingerprint(&relay.PublicKey)
	if node.role != torAuthority {
		return "", nil
	}
	identity, err := newTorKey(filepath.Join(directory, "authority_identity_key"))
	if err != nil {
		return "", err
	}
	signing, err := newTorKey(filepath.Join(directory, "authority_signing_key"))
	if err != nil {
		return "", err
	}
	address := netip.AddrPortFrom(node.addresses.IPv4, torDirectoryPort)
	certificate, err := torCertificate(identity, signing, address)
	if err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(directory, "authority_certificate"), certificate, 0o644); err != nil {
		return "", err
	}
	return fmt.Sprintf("DirAuthority %s orport=%d no-v2 v3ident=%s %s %s\n",
		node.name, torRelayPort, torFingerprint(&identity.PublicKey), address, node.fingerprint), nil
}

// newTorKey creates a key and stores it in a file.
func newTorKey(path string) (*rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, torKeyBits)
	if err != nil {
		return nil, err
	}
	return key, writeFile(path, encodePEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), 0o600)
}

// torCertificate does the same as the program tor-gencert, which most distributions do not have: The identity of an authority
// certifies the key with which the authority signs its votes, and the other way round.
func torCertificate(identity, signing *rsa.PrivateKey, address netip.AddrPort) (string, error) {
	// The signatures do not contain the name of the hash function.
	sign := func(name string, key *rsa.PrivateKey, content []byte) (string, error) {
		digest := sha1.Sum(content)
		signature, err := rsa.SignPKCS1v15(nil, key, crypto.Hash(0), digest[:])
		return encodePEM(name, signature), err
	}
	identityKey := x509.MarshalPKCS1PublicKey(&identity.PublicKey)
	crossCertificate, err := sign("ID SIGNATURE", signing, identityKey)
	if err != nil {
		return "", err
	}
	certificate := "dir-key-certificate-version 3\n" +
		"dir-address " + address.String() + "\n" +
		"fingerprint " + torFingerprint(&identity.PublicKey) + "\n" +
		"dir-key-published " + time.Now().UTC().Add(-clockTolerance).Format(time.DateTime) + "\n" +
		"dir-key-expires " + time.Now().UTC().Add(certificateLifetime).Format(time.DateTime) + "\n" +
		"dir-identity-key\n" + encodePEM("RSA PUBLIC KEY", identityKey) +
		"dir-signing-key\n" + encodePEM("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&signing.PublicKey)) +
		"dir-key-crosscert\n" + crossCertificate +
		"dir-key-certification\n"
	signature, err := sign("SIGNATURE", identity, []byte(certificate))
	return certificate + signature, err
}

// torFingerprint returns the name of a relay or an authority in the network.
func torFingerprint(key *rsa.PublicKey) string {
	return fmt.Sprintf("%X", sha1.Sum(x509.MarshalPKCS1PublicKey(key)))
}

func (node *torNode) config(bandwidthFile, resolvConf string) string {
	lines := []string{
		"Nickname " + node.name,
		fmt.Sprintf("Address %s", node.addresses.IPv4),
		fmt.Sprintf("OutboundBindAddress %s", node.addresses.IPv4),
		fmt.Sprintf("OutboundBindAddress [%s]", node.addresses.IPv6),
		fmt.Sprintf("ORPort %s", netip.AddrPortFrom(node.addresses.IPv4, torRelayPort)),
		"ContactInfo none",
		"AssumeReachable 1", // Relays check this through others, which is not possible at the beginning.
	}
	if node.role == torExit {
		lines = append(lines,
			"ExitRelay 1",
			"IPv6Exit 1",
			"ExitPolicy accept *:*",
			"ServerDNSResolvConfFile "+resolvConf,
			"ServerDNSDetectHijacking 0",
			"ServerDNSTestAddresses "+WebName,
		)
	} else {
		lines = append(lines, "ExitPolicy reject *:*")
	}
	if node.role == torAuthority {
		lines = append(lines,
			"AuthoritativeDirectory 1",
			"V3AuthoritativeDirectory 1",
			fmt.Sprintf("DirPort %s", netip.AddrPortFrom(node.addresses.IPv4, torDirectoryPort)),
			fmt.Sprintf("TestingV3AuthInitialVotingInterval %d", torVotingInterval),
			fmt.Sprintf("TestingV3AuthInitialVoteDelay %d", torVotingDelay),
			fmt.Sprintf("TestingV3AuthInitialDistDelay %d", torVotingDelay),
			fmt.Sprintf("V3AuthVotingInterval %d", torVotingInterval),
			fmt.Sprintf("V3AuthVoteDelay %d", torVotingDelay),
			fmt.Sprintf("V3AuthDistDelay %d", torVotingDelay),
			// New relays would have to prove their stability first.
			"TestingDirAuthVoteExit *",
			"TestingDirAuthVoteGuard *",
			"TestingDirAuthVoteHSDir *",
			"TestingMinExitFlagThreshold 0",
			"V3BandwidthsFile "+bandwidthFile,
		)
	}
	return strings.Join(lines, "\n") + "\n"
}

// vote waits until the authorities know all relays, and then makes them agree on a list of all relays, the consensus.
func (n *TorNetwork) vote(ctx context.Context, m *Machine) error {
	authorities := slices.DeleteFunc(slices.Clone(n.nodes), func(node *torNode) bool { return node.role != torAuthority })
	client := &http.Client{Transport: &http.Transport{
		DisableCompression: true, // Tor can choose another compression than the one that the client asks for.
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			server, err := netip.ParseAddrPort(address)
			if err != nil {
				return nil, err
			}
			return m.dial(ctx, network, server)
		},
	}}
	defer client.CloseIdleConnections()
	// expectRelays checks that a document of all authorities contains all relays.
	expectRelays := func(document, prefix string) error {
		for _, authority := range authorities {
			err := authority.daemon.waitUntil(ctx, func(ctx context.Context) error {
				return authority.expectRelays(ctx, client, document, prefix, len(n.nodes))
			})
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := expectRelays("server/all", "router "); err != nil {
		return err
	}
	// All authorities have to vote at the same time.
	offset := (time.Now().Unix() + torVotingLead) % torVotingInterval
	for _, authority := range authorities {
		if err := authority.control(ctx, fmt.Sprintf("SETCONF TestingV3AuthVotingStartOffset=%d", offset)); err != nil {
			return err
		}
	}
	if err := expectRelays("status-vote/current/consensus", "r "); err != nil {
		return err
	}
	// The others would ask for the consensus only after a while.
	for _, node := range n.nodes {
		if node.role != torAuthority {
			if err := node.control(ctx, "SIGNAL RELOAD"); err != nil {
				return err
			}
		}
	}
	return nil
}

// expectRelays requests a document from an authority and counts the lines that begin with a prefix.
func (node *torNode) expectRelays(ctx context.Context, client *http.Client, document, prefix string, want int) error {
	url := fmt.Sprintf("http://%s/tor/%s", netip.AddrPortFrom(node.addresses.IPv4, torDirectoryPort), document)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, response.Status)
	}
	content, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	got := 0
	for line := range strings.Lines(string(content)) {
		if strings.HasPrefix(line, prefix) {
			got++
		}
	}
	if got < want {
		return fmt.Errorf("%s contains %d of %d relays", url, got, want)
	}
	return nil
}

// control sends a command to a relay.
func (node *torNode) control(ctx context.Context, command string) error {
	c, err := dialTorControl(ctx, node.directory)
	if err != nil {
		return err
	}
	defer c.close()
	return c.command(command)
}

// startOnionService starts another Tor process and returns when clients can find the service.
func (n *TorNetwork) startOnionService(ctx context.Context, l *Lab, m *Machine) error {
	directory, err := l.addDirectory("tor/onion")
	if err != nil {
		return err
	}
	service := filepath.Join(directory, "service")
	for _, path := range []string{directory, service} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
	}
	n.web.issuer = l.authority
	l.cleanup.Add(n.web.close)
	err = m.Do(func() error {
		listener, err := net.Listen("tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), httpPort).String())
		if err == nil {
			n.web.serve(listener, false)
		}
		return err
	})
	if err != nil {
		return err
	}
	config := torConfig(directory) + n.authorities + strings.Join([]string{
		fmt.Sprintf("OutboundBindAddress %s", torOnionAddresses.IPv4),
		"HiddenServiceDir " + service,
		fmt.Sprintf("HiddenServicePort %d 127.0.0.1:%d", httpPort, httpPort),
	}, "\n") + "\n"
	if err := writeFile(filepath.Join(directory, "torrc"), config, 0o644); err != nil {
		return err
	}
	daemon, err := startTor(l, m, "onion", directory)
	if err != nil {
		return err
	}
	var control *torControl
	err = daemon.waitUntil(ctx, func(ctx context.Context) error {
		control, err = dialTorControl(ctx, directory)
		return err
	})
	if err != nil {
		return err
	}
	defer control.close()
	if err := control.command("SETEVENTS HS_DESC"); err != nil {
		return err
	}
	if err := control.waitForDescriptors(ctx); err != nil {
		return fmt.Errorf("the onion service has not been published: %w%s", err, daemon.endOfLog())
	}
	name, err := os.ReadFile(filepath.Join(service, "hostname"))
	if err != nil {
		return err
	}
	n.Onion = strings.TrimSpace(string(name))
	return nil
}

func (n *TorNetwork) prepareClient(_ *Lab, client *Machine) error {
	return client.writeEtc(strings.TrimPrefix(torDefaults, "/etc/"), n.authorities, 0o644)
}

func (n *TorNetwork) check(ctx context.Context, l *Lab, client *Machine) error {
	directory, err := l.addDirectory("tor/" + client.Name)
	if err != nil {
		return err
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return err
	}
	// Except for the directory and the port, Tor uses its default values.
	daemon, err := l.startDaemon(client, client.Name+"-tor", "tor", "--ignore-missing-torrc", "-f", "/nonexistent",
		"--DataDirectory", directory, "--SocksPort", "127.0.0.1:9050")
	if err != nil {
		return err
	}
	if err := daemon.waitForLog(ctx, "Bootstrapped 100%"); err != nil {
		return err
	}
	proxy := []string{"--proxy", "socks5h://127.0.0.1:9050"}
	if err := client.expectAddresses(ctx, n.Exit, proxy...); err != nil {
		return err
	}
	if err := client.expectDownload(ctx, proxy...); err != nil {
		return err
	}
	response, err := client.curl(ctx, append(proxy, "https://check.torproject.org/api/ip")...)
	if err != nil {
		return err
	}
	if !strings.Contains(response, `"IsTor":true`) {
		return fmt.Errorf("the web server does not recognize the Tor network: %s", response)
	}
	if err := client.expectAddress(ctx, netip.MustParseAddr("127.0.0.1"), "http://"+n.Onion, proxy...); err != nil {
		return err
	}
	return daemon.stop()
}
