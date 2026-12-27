package services

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// Service is a part of the lab that has to be requested.
type Service string

// The services of the lab. The client, the web server and the DNS servers always exist.
const (
	SOCKS       Service = "socks"
	HTTPProxy   Service = "http-proxy"
	SSH         Service = "ssh"
	OpenVPN     Service = "openvpn"
	WireGuard   Service = "wireguard"
	OpenConnect Service = "openconnect"
	PPPoE       Service = "pppoe"
	Tor         Service = "tor"
)

// All contains all services.
var All = []Service{SOCKS, HTTPProxy, SSH, OpenVPN, WireGuard, OpenConnect, PPPoE, Tor}

// Peer is the computer that [Lab.AddPeer] adds. It does not offer any service, but [Lab.CaptureServer] can record its packets.
const Peer Service = "peer"

const (
	// startTimeout limits the time in which a lab has to start. Without hardware virtualization, the Tor network needs
	// about half a minute, and several times as long if the computer is busy.
	startTimeout = 5 * time.Minute
	// logTimeout limits the time in which a program has to describe the state of a machine.
	logTimeout = time.Minute

	// artifactsVariable is the environment variable with the directory for files that explain a failure.
	artifactsVariable = "PALLIUM_TEST_ARTIFACTS"
)

// Credentials give access to a service. Every lab has other passwords.
type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func newCredentials() Credentials { return Credentials{Username: "alice", Password: rand.Text()} }

// A Lab is a small internet with a computer on which pallium runs. The fields of services that were not requested are
// nil.
//
// The JSON representation contains all addresses and credentials, so that other programs can use the lab.
type Lab struct {
	// Client is the machine on which pallium runs. It is a computer at home with the network interface eth0. If a server
	// on the internet sees one of its addresses, a connection has bypassed the hops of pallium.
	Client *Machine `json:"client"`
	// AuthorityFile is the certificate of the authority that has signed all others. On Debian and Ubuntu, the client already trusts it.
	AuthorityFile string `json:"certificate_authority"`

	Web *WebServer  `json:"web"`
	DNS *DNSServers `json:"dns"`

	SOCKS       *SOCKSServer       `json:"socks,omitempty"`
	HTTPProxy   *HTTPProxyServer   `json:"http_proxy,omitempty"`
	SSH         *SSHServer         `json:"ssh,omitempty"`
	OpenVPN     *OpenVPNServer     `json:"openvpn,omitempty"`
	WireGuard   *WireGuardServer   `json:"wireguard,omitempty"`
	OpenConnect *OpenConnectServer `json:"openconnect,omitempty"`
	PPPoE       *PPPoEServer       `json:"pppoe,omitempty"`
	Tor         *TorNetwork        `json:"tor,omitempty"`

	services  map[Service]server
	directory string // of all files of the lab
	authority *authority
	router    *Machine
	cleanup   sysutil.Cleanup

	mu       sync.Mutex // protects the following fields
	machines []*Machine
	clients  int
	daemons  []*daemon
}

// server is what the services have in common.
type server interface {
	// start starts the server, prepares the client of the lab, and returns when it can use the server.
	start(ctx context.Context, l *Lab) error
	// prepareClient does what a user has to do on a computer at home before the first use, such as storing a password.
	prepareClient(l *Lab, client *Machine) error
	// check uses the server with an ordinary client program. The machine exists only for this purpose.
	check(ctx context.Context, l *Lab, client *Machine) error
}

// Start starts a lab for a test and stops it when the test ends. If the test fails, the logs of all services and the
// state of the network are saved with the artifacts of the test.
func Start(t testing.TB, services ...Service) *Lab {
	t.Helper()
	l, err := New(services...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if directory, ok := artifactDirectory(t); ok && t.Failed() {
			if err := l.SaveLogs(filepath.Join(directory, "lab")); err != nil {
				t.Errorf("cannot save the logs of the lab: %v", err)
			}
		}
		if err := l.Close(); err != nil {
			t.Errorf("cannot stop the lab: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), startTimeout)
	defer cancel()
	begin := time.Now()
	if err := l.Start(ctx); err != nil {
		t.Fatalf("cannot start the lab: %v", err)
	}
	t.Logf("The lab with the services %v has started within %v", services, time.Since(begin).Round(time.Millisecond))
	return l
}

// artifactDirectory returns the directory for files that explain why a test has failed. There is none if nobody wants
// to keep such files.
func artifactDirectory(t testing.TB) (path string, ok bool) {
	directory := os.Getenv(artifactsVariable)
	return filepath.Join(directory, strings.ReplaceAll(t.Name(), "/", "_")), directory != ""
}

// New plans a lab with the given services. Their addresses and passwords are valid from the beginning.
func New(services ...Service) (*Lab, error) {
	l := &Lab{Web: newWebServer(), DNS: newDNSServers(), services: make(map[Service]server)}
	for _, service := range services {
		switch service {
		case SOCKS:
			l.SOCKS = newSOCKSServer()
			l.services[service] = l.SOCKS
		case HTTPProxy:
			l.HTTPProxy = newHTTPProxyServer()
			l.services[service] = l.HTTPProxy
		case SSH:
			l.SSH = newSSHServer()
			l.services[service] = l.SSH
		case OpenVPN:
			l.OpenVPN = newOpenVPNServer()
			l.services[service] = l.OpenVPN
		case WireGuard:
			l.WireGuard = newWireGuardServer()
			l.services[service] = l.WireGuard
		case OpenConnect:
			l.OpenConnect = newOpenConnectServer()
			l.services[service] = l.OpenConnect
		case PPPoE:
			l.PPPoE = newPPPoEServer()
			l.services[service] = l.PPPoE
		case Tor:
			l.Tor = newTorNetwork()
			l.services[service] = l.Tor
		default:
			return nil, fmt.Errorf("unknown service %q", service)
		}
	}
	return l, nil
}

// Start starts the lab and returns when the client can use all services. Afterwards, Close must be called even if there
// is an error. This makes it possible to save the logs before.
func (l *Lab) Start(ctx context.Context) error {
	if os.Getuid() != 0 {
		return errors.New("the lab requires root privileges. A test can use them and run pallium as another user")
	}
	var err error
	if l.directory, err = os.MkdirTemp("", "pallium-lab-"); err != nil {
		return err
	}
	l.cleanup.Add(func() error { return os.RemoveAll(l.directory) })
	// Some servers give up their root privileges and need access to their files.
	if err := os.Chmod(l.directory, 0o755); err != nil {
		return err
	}
	if l.authority, err = newAuthority(); err != nil {
		return err
	}
	if l.AuthorityFile, err = l.writeFile("authority.pem", l.authority.certificatePEM(), 0o644); err != nil {
		return err
	}

	l.cleanup.Add(l.closeMachines)
	if l.router, err = l.addMachine("internet", etcOverlay); err != nil {
		return err
	}
	if err := setUpRouter(l.router); err != nil {
		return err
	}
	l.cleanup.Add(func() error {
		l.DNS.close()
		return nil
	})
	l.cleanup.Add(l.Web.close)
	if err := l.startTarget(ctx); err != nil {
		return err
	}
	if l.Client, err = l.addClient(etcCopy); err != nil {
		return err
	}

	l.cleanup.Add(l.stopDaemons)
	starts := make([]func(context.Context) error, 0, len(l.services))
	for name, service := range l.services {
		starts = append(starts, func(ctx context.Context) error {
			if err := service.start(ctx, l); err != nil {
				return fmt.Errorf("cannot start the service %s: %w", name, err)
			}
			return nil
		})
	}
	return inParallel(ctx, starts...)
}

// Close stops all services and removes the machines and all files of the lab.
func (l *Lab) Close() error { return l.cleanup.Run() }

// Check uses a service with an ordinary client program instead of pallium. If a test of pallium fails, this shows
// whether the service is the reason. The program runs on a new machine, so nothing changes for the client.
func (l *Lab) Check(ctx context.Context, name Service) error {
	service := l.services[name]
	if service == nil {
		return fmt.Errorf("the lab does not contain the service %q", name)
	}
	client, err := l.addClient(etcOverlay)
	if err != nil {
		return err
	}
	if err := service.prepareClient(l, client); err != nil {
		return err
	}
	if err := service.check(ctx, l, client); err != nil {
		return fmt.Errorf("the service %s does not work: %w", name, err)
	}
	return nil
}

// addMachine creates a machine that is not connected to a network yet.
func (l *Lab) addMachine(name string, etc func(directory string) etcSetup) (*Machine, error) {
	directory, err := l.addDirectory(filepath.Join("etc", name))
	if err != nil {
		return nil, err
	}
	m, err := newMachine(name, etc(directory))
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.machines = append(l.machines, m)
	return m, nil
}

// startTarget creates the machine that clients of the internet want to reach, and its servers.
func (l *Lab) startTarget(ctx context.Context) error {
	target, err := l.addMachine("target", etcOverlay)
	if err != nil {
		return err
	}
	if err := connect(target, l.router, "eth0", target.Name, targetNetwork, l.Web.Addresses); err != nil {
		return err
	}
	if err := target.Do(func() error { return addLocalAddresses(publicResolver) }); err != nil {
		return err
	}
	if err := l.DNS.listen(ctx, target, l.DNS.Public.All()...); err != nil {
		return err
	}
	if err := l.DNS.listen(ctx, l.router, l.DNS.Provider.All()...); err != nil {
		return err
	}
	return l.Web.start(ctx, target, l.authority)
}

// addServer creates a machine for a server on the internet.
func (l *Lab) addServer(name string, addresses ...Addresses) (*Machine, error) {
	m, err := l.addMachine(name, etcOverlay)
	if err != nil {
		return nil, err
	}
	if err := m.useDNS(l.DNS.Public); err != nil {
		return nil, err
	}
	return m, connect(m, l.router, "eth0", name, serverNetwork, addresses...)
}

// AddPeer adds another computer to the internet, on which a test can run programs of its own.
func (l *Lab) AddPeer(t testing.TB) *Machine {
	t.Helper()
	m, err := l.addServer(string(Peer), peerAddresses)
	if err != nil {
		t.Fatalf("cannot add a computer to the lab: %v", err)
	}
	return m
}

// addClient creates a computer at home. The first one is that of pallium.
func (l *Lab) addClient(etc func(directory string) etcSetup) (*Machine, error) {
	l.mu.Lock()
	number := l.clients
	l.clients++
	l.mu.Unlock()
	name, addresses := "client", clientAddresses
	for range number {
		addresses = Addresses{addresses.IPv4.Next(), addresses.IPv6.Next()}
	}
	if number > 0 {
		name += fmt.Sprint(number + 1)
	}
	m, err := l.addMachine(name, etc)
	if err != nil {
		return nil, err
	}
	if err := m.useDNS(l.DNS.Provider); err != nil {
		return nil, err
	}
	if err := m.Do(l.trustAuthority); err != nil {
		return nil, err
	}
	return m, connect(m, l.router, "eth0", name, homeNetwork, addresses)
}

// trustAuthority makes the programs on the current machine trust the servers of the lab. This only works on Debian and Ubuntu, where
// one file in /etc contains the certificates for most programs. The program update-ca-certificates would need seconds. On other
// distributions, a program has to use AuthorityFile.
func (l *Lab) trustAuthority() error {
	const path = "/etc/ssl/certs/ca-certificates.crt"
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !info.Mode().IsRegular() { // A link leads to a file of the system.
		return nil
	}
	return errors.Join(err, appendFile(path, l.authority.certificatePEM()))
}

func (l *Lab) closeMachines() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var errs []error
	for _, m := range l.machines {
		errs = append(errs, m.close())
	}
	return errors.Join(errs...)
}

// addDirectory creates a directory for files of the lab.
func (l *Lab) addDirectory(name string) (string, error) {
	path := filepath.Join(l.directory, name)
	return path, os.MkdirAll(path, 0o755)
}

// writeFile creates a file of the lab and returns its path. The name can contain directories.
func (l *Lab) writeFile(name, content string, mode os.FileMode) (string, error) {
	path := filepath.Join(l.directory, name)
	return path, replaceFile(path, content, mode)
}

// SaveLogs copies the logs of all services to a directory, and describes the network of each machine there. It does not
// copy files with passwords or keys.
func (l *Lab) SaveLogs(directory string) error {
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	errs := []error{
		writeFile(filepath.Join(directory, "dns.log"), formatLines(l.DNS.Queries()), 0o644),
		writeFile(filepath.Join(directory, "web.log"), formatLines(l.Web.Requests()), 0o644),
	}
	if l.directory != "" {
		errs = append(errs, filepath.WalkDir(l.directory, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() || filepath.Ext(path) != ".log" {
				return err
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return writeFile(filepath.Join(directory, filepath.Base(path)), string(content), 0o644)
		}))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range l.machines {
		errs = append(errs, writeFile(filepath.Join(directory, "network-"+m.Name+".txt"), m.describeNetwork(), 0o644))
	}
	return errors.Join(errs...)
}

// networkScript prints everything that determines the way of a packet.
const networkScript = `for command in "ip -statistics address" "ip rule" "ip -6 rule" "ip route show table all" \
	"ip -6 route show table all" "ip neighbour" "nft list ruleset" "ss --all --numeric --processes --tcp --udp" \
	"cat /etc/resolv.conf"; do
	echo "+ $command"
	$command
	echo
done 2>&1`

func (m *Machine) describeNetwork() string {
	ctx, cancel := context.WithTimeout(context.Background(), logTimeout)
	defer cancel()
	out, err := m.run(ctx, "", "sh", "-c", networkScript)
	if err != nil {
		out += "\n" + err.Error() + "\n"
	}
	return out
}

func formatLines[T any](entries []T) string {
	var text strings.Builder
	for _, entry := range entries {
		fmt.Fprintln(&text, entry)
	}
	return text.String()
}

// inParallel calls all functions at the same time and waits until all of them have returned. After an error, it cancels
// the others. It returns only the first error, because the following ones can be consequences of it.
func inParallel(ctx context.Context, functions ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var group sync.WaitGroup
	var once sync.Once
	var first error
	for _, f := range functions {
		group.Go(func() {
			if err := f(ctx); err != nil {
				once.Do(func() {
					first = err
					cancel()
				})
			}
		})
	}
	group.Wait()
	return first
}
