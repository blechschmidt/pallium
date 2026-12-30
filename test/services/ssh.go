package services

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

const sshPort = 22

// SSHServer is an OpenSSH server. Clients can log in with a key or a password, also as root.
//
// The machines at home have the key and know the server, so "ssh alice@ssh.test" works there without any option.
type SSHServer struct {
	Addresses
	Port uint16 `json:"port"`
	Credentials
	// KeyFile is the private key of the clients. All users can read it. The program ssh accepts this because the file
	// belongs to somebody else.
	KeyFile string `json:"key_file"`
	// KnownHostsFile contains the public key of the server.
	KnownHostsFile string `json:"known_hosts_file"`
}

func newSSHServer() *SSHServer {
	return &SSHServer{Addresses: sshAddresses, Port: sshPort, Credentials: newCredentials()}
}

// sshdConfig is the configuration of the server. StrictModes would reject the file with the public key of the clients,
// because every user can create files in /tmp.
const sshdConfig = `Port {{port}}
HostKey {{directory}}/host_key
AuthorizedKeysFile {{directory}}/authorized_keys
StrictModes no
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
PermitTunnel yes
MaxStartups 100
PidFile none
LogLevel VERBOSE
`

func (s *SSHServer) start(ctx context.Context, l *Lab) error {
	m, err := l.addServer("ssh", s.Addresses)
	if err != nil {
		return err
	}
	if err := m.addUser(ctx, s.Credentials); err != nil {
		return err
	}
	// sshd does not let users in who have no password, even with a key.
	if err := m.setPassword(ctx, Credentials{"root", s.Password}); err != nil {
		return err
	}
	config, err := s.writeFiles(l)
	if err != nil {
		return err
	}
	if err := s.prepareClient(l, l.Client); err != nil {
		return err
	}
	daemon, err := l.startDaemon(m, "ssh", "/usr/sbin/sshd", "-D", "-e", "-f", config)
	if err != nil {
		return err
	}
	return daemon.waitUntil(ctx, func(ctx context.Context) error { return s.logIn(ctx, l.router, s.Password) })
}

// writeFiles creates the keys and returns the path of the configuration.
func (s *SSHServer) writeFiles(l *Lab) (config string, err error) {
	hostKey, hostPublicKey, err := newSSHKey()
	if err != nil {
		return "", err
	}
	clientKey, clientPublicKey, err := newSSHKey()
	if err != nil {
		return "", err
	}
	directory, err := l.addDirectory("ssh")
	if err != nil {
		return "", err
	}
	if _, err := l.writeFile("ssh/host_key", hostKey, 0o600); err != nil {
		return "", err
	}
	if _, err := l.writeFile("ssh/authorized_keys", clientPublicKey, 0o644); err != nil {
		return "", err
	}
	knownHosts := strings.Join([]string{sshName, s.IPv4.String(), s.IPv6.String()}, ",") + " " + hostPublicKey
	if s.KnownHostsFile, err = l.writeFile("ssh/known_hosts", knownHosts, 0o644); err != nil {
		return "", err
	}
	if s.KeyFile, err = l.writeFile("ssh/client_key", clientKey, 0o644); err != nil {
		return "", err
	}
	if err := giveTo("nobody", s.KeyFile); err != nil {
		return "", err
	}
	return l.writeFile("ssh/sshd_config", strings.NewReplacer(
		"{{port}}", strconv.Itoa(int(s.Port)), "{{directory}}", directory,
	).Replace(sshdConfig), 0o644)
}

// newSSHKey returns a private key and its public key in the formats of OpenSSH.
func newSSHKey() (private, public string, err error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		return "", "", err
	}
	converted, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(block)), string(ssh.MarshalAuthorizedKey(converted)), nil
}

// logIn logs in with a password and disconnects again.
func (s *SSHServer) logIn(ctx context.Context, m *Machine, password string) error {
	conn, err := m.dial(ctx, "tcp", netip.AddrPortFrom(s.IPv4, s.Port))
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	client, _, _, err := ssh.NewClientConn(conn, "", &ssh.ClientConfig{
		User: s.Username, Auth: []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // The check with the program ssh verifies the key.
	})
	if err != nil {
		return err
	}
	return client.Close()
}

func (s *SSHServer) prepareClient(l *Lab, client *Machine) error {
	// In the user namespaces of pallium, there is no root user to whom the files could belong. In this case, ssh rejects
	// files in the directory ssh_config.d, but not this one.
	err := client.Do(func() error {
		config := fmt.Sprintf("\nHost %s %s %s\n\tIdentityFile %s\n", sshName, s.IPv4, s.IPv6, s.KeyFile)
		return appendFile("/etc/ssh/ssh_config", config)
	})
	if err != nil {
		return err
	}
	knownHosts, err := os.ReadFile(s.KnownHostsFile)
	if err != nil {
		return err
	}
	return client.writeEtc("ssh/ssh_known_hosts", string(knownHosts), 0o644)
}

func (s *SSHServer) check(ctx context.Context, l *Lab, client *Machine) error {
	for _, login := range []struct{ user, address string }{
		{s.Username, sshName}, {"root", s.IPv4.String()}, {s.Username, s.IPv6.String()},
	} {
		destination := login.user + "@" + login.address
		out, err := client.run(ctx, "", "ssh", "-o", "BatchMode=yes", destination, "id", "--user", "--name")
		if err != nil {
			return err
		}
		if got := strings.TrimSpace(out); got != login.user {
			return fmt.Errorf("ssh %s runs programs as %q", destination, got)
		}
	}
	if err := s.logIn(ctx, client, s.Password); err != nil {
		return err
	}
	if err := expectRejection(s.logIn(ctx, client, "wrong"), "unable to authenticate"); err != nil {
		return err
	}
	// Without the configuration of the lab, ssh does not find the key.
	_, err := client.run(ctx, "", "ssh", "-F", "none", "-o", "BatchMode=yes", s.Username+"@"+sshName, "true")
	if err := expectRejection(err, "Permission denied"); err != nil {
		return err
	}
	// Like pallium, use the server to forward connections.
	forwarder := netip.MustParseAddrPort("127.0.0.1:1080")
	daemon, err := l.startDaemon(client, client.Name+"-ssh", "ssh", "-o", "BatchMode=yes", "-N",
		"-D", forwarder.String(), s.Username+"@"+sshName)
	if err != nil {
		return err
	}
	err = daemon.waitUntil(ctx, func(ctx context.Context) error {
		conn, err := client.dial(ctx, "tcp", forwarder)
		if err != nil {
			return err
		}
		return conn.Close()
	})
	if err != nil {
		return err
	}
	proxy := []string{"--proxy", proxyURL("socks5h", forwarder.Addr(), forwarder.Port(), Credentials{})}
	if err := client.expectAddresses(ctx, s.Addresses, proxy...); err != nil {
		return err
	}
	if err := client.expectDownload(ctx, proxy...); err != nil {
		return err
	}
	return daemon.stop()
}
