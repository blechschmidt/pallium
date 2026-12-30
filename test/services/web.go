package services

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	httpPort  = 80
	httpsPort = 443
	// maximumDownload limits the size that a client can request.
	maximumDownload = 1 << 30
)

// WebServer tells clients which address it sees. It replaces public services such as api.ipify.org. It accepts HTTP and
// HTTPS on all addresses of its machine and for all names.
//
//	/              the address of the client as plain text, like https://api.ipify.org
//	/text          the same, like https://wtfismyip.com/text
//	/json          the same with more details, see [Visitor]
//	/api/ip        whether the address belongs to the Tor network, like https://check.torproject.org/api/ip
//	/download/<n>  n bytes
//	/upload        the number of bytes that the client has sent
//
// Tests can add further pages with [WebServer.Handle].
type WebServer struct {
	Addresses

	handler *http.ServeMux
	issuer  *authority
	running sync.WaitGroup

	mu           sync.Mutex // protects the following fields
	requests     []Request
	certificates map[string]*tls.Certificate
	servers      []*http.Server
}

// Visitor is what the web server knows about a client.
type Visitor struct {
	Address netip.Addr `json:"address"`
	Port    uint16     `json:"port"`
	// Host is the name or address that the client has requested.
	Host string `json:"host"`
	// TLS says whether the client uses HTTPS.
	TLS bool `json:"tls"`
}

// A Request is a request that the web server has received.
type Request struct {
	Time   time.Time
	Client netip.AddrPort
	Method string
	URL    string
}

func (r Request) String() string {
	return fmt.Sprintf("%s %s %s %s", r.Time.Format(time.RFC3339Nano), r.Client, r.Method, r.URL)
}

func newWebServer() *WebServer {
	s := &WebServer{Addresses: webAddresses, certificates: make(map[string]*tls.Certificate)}
	mux := http.NewServeMux()
	for _, path := range []string{"/{$}", "/text"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, newVisitor(r).Address) })
	}
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, newVisitor(r)) })
	mux.HandleFunc("/api/ip", func(w http.ResponseWriter, r *http.Request) {
		address := newVisitor(r).Address
		// The names of these properties are those of the public service.
		writeJSON(w, map[string]any{"IsTor": slices.Contains(torExitAddresses.All(), address), "IP": address})
	})
	mux.HandleFunc("/download/{size}", download)
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		size, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return // The client is gone.
		}
		fmt.Fprint(w, size)
	})
	s.handler = mux
	return s
}

func newVisitor(r *http.Request) Visitor {
	client := clientOf(r)
	return Visitor{Address: client.Addr(), Port: client.Port(), Host: r.Host, TLS: r.TLS != nil}
}

func clientOf(r *http.Request) netip.AddrPort {
	client := netip.MustParseAddrPort(r.RemoteAddr)
	return netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(value)
}

func download(w http.ResponseWriter, r *http.Request) {
	size, err := strconv.ParseInt(r.PathValue("size"), 10, 64)
	if err != nil || size < 0 || size > maximumDownload {
		http.Error(w, "invalid size", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	io.CopyN(w, zeros{}, size)
}

// zeros is a source of any number of null bytes.
type zeros struct{}

func (zeros) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

// Handle adds a page. The pattern is one for [http.ServeMux], and must not exist yet.
func (s *WebServer) Handle(pattern string, handler http.HandlerFunc) {
	s.handler.HandleFunc(pattern, handler)
}

// Requests returns all requests so far.
func (s *WebServer) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// ServeHTTP implements [http.Handler].
func (s *WebServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	s.mu.Lock()
	s.requests = append(s.requests, Request{time.Now(), clientOf(r), r.Method, scheme + r.Host + r.RequestURI})
	s.mu.Unlock()
	s.handler.ServeHTTP(w, r)
}

// start starts the server on all addresses of a machine.
func (s *WebServer) start(ctx context.Context, m *Machine, issuer *authority) error {
	s.issuer = issuer
	return m.Do(func() error {
		for port, encrypted := range map[int]bool{httpPort: false, httpsPort: true} {
			listener, err := listenConfig.Listen(ctx, "tcp", net.JoinHostPort("", strconv.Itoa(port)))
			if err != nil {
				return fmt.Errorf("cannot start the web server on %s: %w", m.Name, err)
			}
			s.serve(listener, encrypted)
		}
		return nil
	})
}

// serve answers the requests that arrive at a listener.
func (s *WebServer) serve(listener net.Listener, encrypted bool) {
	server := &http.Server{
		Handler:   s,
		TLSConfig: &tls.Config{GetCertificate: s.certificateFor},
		// A failed handshake is the expected result of some tests. The client reports it, too.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	s.mu.Lock()
	s.servers = append(s.servers, server)
	s.mu.Unlock()
	s.running.Go(func() {
		if encrypted {
			server.ServeTLS(listener, "", "")
		} else {
			server.Serve(listener)
		}
	})
}

// close ends all connections and waits until the server does not accept new ones.
func (s *WebServer) close() error {
	s.mu.Lock()
	var errs []error
	for _, server := range s.servers {
		errs = append(errs, server.Close())
	}
	s.mu.Unlock()
	s.running.Wait()
	return errors.Join(errs...)
}

// certificateFor returns a certificate for the name that a client asks for, whatever it is. A client that uses an
// address does not send a name.
func (s *WebServer) certificateFor(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := hello.ServerName
	if name == "" {
		name = hello.Conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().String()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if certificate := s.certificates[name]; certificate != nil {
		return certificate, nil
	}
	certificate, err := s.issuer.issue(x509.ExtKeyUsageServerAuth, name)
	if err != nil {
		return nil, err
	}
	s.certificates[name] = &certificate
	return &certificate, nil
}
