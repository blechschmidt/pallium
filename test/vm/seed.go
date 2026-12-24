package vm

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path"
	"strings"
	"time"
)

// guestDir is the directory of the harness in the guest.
const guestDir = "/opt/pallium-test"

// cloudConfig is the configuration of cloud-init. It is encoded as JSON, which is a subset of YAML.
type cloudConfig struct {
	DisableRoot  bool              `json:"disable_root"`
	PasswordAuth bool              `json:"ssh_pwauth"`
	HostKeys     map[string]string `json:"ssh_keys"`
	Users        []cloudUser       `json:"users"`
	WriteFiles   []cloudFile       `json:"write_files"`
	RunCommands  [][]string        `json:"runcmd"`
}

type cloudUser struct {
	Name           string   `json:"name"`
	UID            int      `json:"uid,omitempty"`
	Shell          string   `json:"shell,omitempty"`
	Sudo           string   `json:"sudo,omitempty"`
	LockPassword   bool     `json:"lock_passwd"`
	AuthorizedKeys []string `json:"ssh_authorized_keys"`
}

type cloudFile struct {
	Path        string `json:"path"`
	Permissions string `json:"permissions"`
	Encoding    string `json:"encoding"`
	Content     []byte `json:"content"` // encoding/json encodes it as base64
}

// newCloudConfig returns the configuration for an image. seedURL is the address of the seed server.
func newCloudConfig(keys *imageKeys, seedURL string) (*cloudConfig, error) {
	c := &cloudConfig{
		HostKeys: map[string]string{
			"ed25519_private": string(keys.hostPrivate),
			"ed25519_public":  string(keys.hostPublic),
		},
		Users: []cloudUser{
			{Name: "root", LockPassword: true, AuthorizedKeys: []string{string(keys.clientPublic)}},
			{Name: TestUser, UID: 1000, Shell: "/bin/bash", Sudo: "ALL=(ALL) NOPASSWD:ALL", LockPassword: true,
				AuthorizedKeys: []string{string(keys.clientPublic)}},
		},
		RunCommands: [][]string{{path.Join(guestDir, "provision.sh"), seedURL}},
	}
	err := fs.WalkDir(provisionFiles, "provision", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := provisionFiles.ReadFile(name)
		if err != nil {
			return err
		}
		permissions := "0644"
		if strings.HasSuffix(name, ".sh") {
			permissions = "0755"
		}
		c.WriteFiles = append(c.WriteFiles, cloudFile{
			Path:        path.Join(guestDir, path.Base(name)),
			Permissions: permissions,
			Encoding:    "b64",
			Content:     content,
		})
		return nil
	})
	return c, err
}

// seedServer provides the configuration of cloud-init and the tools to the guest that is being provisioned. It listens
// only on the loopback interface, which the guest reaches at 10.0.2.2.
type seedServer struct {
	server http.Server
	url    string // as seen by the guest
}

// startSeedServer starts a server. config returns the configuration, given the URL of the server. toolPaths are the
// downloaded tools.
func startSeedServer(instance string, config func(url string) (*cloudConfig, error), toolPaths []string) (*seedServer, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	// Other users of the system can connect to the server, but they do not know the path.
	secret := "/" + rand.Text() + "/"
	s := &seedServer{url: fmt.Sprintf("http://10.0.2.2:%d%s", listener.Addr().(*net.TCPAddr).Port, secret)}
	userData, err := config(strings.TrimSuffix(s.url, "/"))
	if err != nil {
		listener.Close()
		return nil, err
	}
	metaData := fmt.Sprintf("instance-id: %s\nlocal-hostname: pallium-test-vm\n", instance)

	mux := http.NewServeMux()
	serve := func(name string, content []byte) {
		mux.HandleFunc("GET "+secret+name, func(w http.ResponseWriter, _ *http.Request) { w.Write(content) })
	}
	serve("meta-data", []byte(metaData))
	serve("user-data", append([]byte("#cloud-config\n"), marshalIndent(userData)...))
	serve("vendor-data", nil)
	mux.HandleFunc("GET "+secret+"tools.tar", func(w http.ResponseWriter, _ *http.Request) {
		if err := writeTools(w, toolPaths); err != nil {
			// The status was already sent. Closing the connection tells the client that the file is incomplete.
			panic(http.ErrAbortHandler)
		}
	})
	s.server.Handler = mux
	s.server.ReadHeaderTimeout = 30 * time.Second
	go s.server.Serve(listener)
	return s, nil
}

func (s *seedServer) stop() error {
	if err := s.server.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
