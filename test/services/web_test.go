package services

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// startWeb starts a web server on the loopback interface. The client connects to it whatever the URL is, and accepts
// only the certificates of the lab.
func startWeb(t *testing.T) (*WebServer, *http.Client) {
	t.Helper()
	issuer, err := newAuthority()
	if err != nil {
		t.Fatal(err)
	}
	s := newWebServer()
	s.issuer = issuer
	servers := make(map[string]string) // addresses by the port of the URL
	for port, encrypted := range map[string]bool{"80": false, "443": true} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		servers[port] = listener.Addr().String()
		s.serve(listener, encrypted)
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer.certificate)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return new(net.Dialer).DialContext(ctx, network, servers[port])
		},
	}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		if err := s.close(); err != nil {
			t.Errorf("cannot stop the web server: %v", err)
		}
	})
	return s, &http.Client{Transport: transport, Timeout: testTimeout}
}

// get requests a URL and returns the response, which must have the given status.
func get(t *testing.T, client *http.Client, url string, status int) string {
	t.Helper()
	response, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("%s: %v", url, err)
	}
	if response.StatusCode != status {
		t.Errorf("%s: got the status %d, want %d", url, response.StatusCode, status)
	}
	return string(content)
}

func TestWebServerWithFurtherPages(t *testing.T) {
	t.Parallel()
	s, client := startWeb(t)
	s.Handle("GET /page/{name}", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "page ", r.PathValue("name")) })
	if got := get(t, client, "http://web.test/page/one", http.StatusOK); got != "page one" {
		t.Errorf("got %q", got)
	}
	requests := s.Requests()
	if len(requests) != 1 || requests[0].URL != "http://web.test/page/one" || requests[0].Method != http.MethodGet {
		t.Errorf("the server has noted these requests: %v", requests)
	}
}

func TestWebServerReturnsTheAddress(t *testing.T) {
	t.Parallel()
	s, client := startWeb(t)
	for _, url := range []string{
		"http://web.test", "https://web.test", "https://api.ipify.org", "https://wtfismyip.com/text",
	} {
		if got := get(t, client, url, http.StatusOK); got != "127.0.0.1" {
			t.Errorf("%s: got %q", url, got)
		}
	}
	for url, encrypted := range map[string]bool{"http://web.test/json": false, "https://other.test/json": true} {
		var got Visitor
		if err := json.Unmarshal([]byte(get(t, client, url, http.StatusOK)), &got); err != nil {
			t.Fatal(err)
		}
		requests := s.Requests()
		want := Visitor{
			Address: netip.MustParseAddr("127.0.0.1"), Port: requests[len(requests)-1].Client.Port(),
			Host: strings.Split(url, "/")[2], TLS: encrypted,
		}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", url, got, want)
		}
	}
	get(t, client, "http://web.test/missing", http.StatusNotFound)
}

func TestWebServerRecognizesTheTorNetwork(t *testing.T) {
	t.Parallel()
	s := newWebServer()
	for address, want := range map[string]string{
		"127.0.0.1:1000":                          `{"IP":"127.0.0.1","IsTor":false}`,
		"[::ffff:198.51.100.76]:1000":             `{"IP":"198.51.100.76","IsTor":true}`,
		"[2001:db8:198::76]:1000":                 `{"IP":"2001:db8:198::76","IsTor":true}`,
		clientAddresses.IPv4.String() + ":1000":   `{"IP":"203.0.113.10","IsTor":false}`,
		torOnionAddresses.IPv4.String() + ":1000": `{"IP":"198.51.100.77","IsTor":false}`,
	} {
		request := httptest.NewRequest(http.MethodGet, "http://check.torproject.org/api/ip", nil)
		request.RemoteAddr = address
		response := httptest.NewRecorder()
		s.ServeHTTP(response, request)
		if got := strings.TrimSpace(response.Body.String()); got != want {
			t.Errorf("%s: got %s, want %s", address, got, want)
		}
	}
}

func TestWebServerTransfersData(t *testing.T) {
	t.Parallel()
	_, client := startWeb(t)
	for _, size := range []int{0, 1, 100_000} {
		if got := get(t, client, fmt.Sprintf("https://web.test/download/%d", size), http.StatusOK); len(got) != size {
			t.Errorf("got %d of %d bytes", len(got), size)
		}
	}
	for _, size := range []string{"-1", "x", "99999999999999999999", fmt.Sprint(maximumDownload + 1)} {
		get(t, client, "http://web.test/download/"+size, http.StatusBadRequest)
	}
	response, err := client.Post("http://web.test/upload", "", strings.NewReader(strings.Repeat("x", 100_000)))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if got, err := io.ReadAll(response.Body); err != nil || string(got) != "100000" {
		t.Errorf("the server has received %s bytes, error: %v", got, err)
	}
}

func TestWebServerHasACertificateForEveryName(t *testing.T) {
	t.Parallel()
	s, client := startWeb(t)
	for _, host := range []string{"web.test", "check.torproject.org", "127.0.0.1"} {
		get(t, client, "https://"+host, http.StatusOK)
	}
	if len(s.certificates) != 3 {
		t.Errorf("the server has %d certificates", len(s.certificates))
	}
	// A client that does not know the authority must reject the server.
	stranger := &http.Client{Transport: &http.Transport{DialContext: client.Transport.(*http.Transport).DialContext}}
	if _, err := stranger.Get("https://web.test"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("a client without the certificate of the authority gets the error %v", err)
	}
	// So must a client that has asked for another name. The server uses its address because the client sends no name.
	if _, err := client.Get("https://192.0.2.1"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("a client gets the error %v when it reaches another server", err)
	}
}

func TestWebRequestsAreRecorded(t *testing.T) {
	t.Parallel()
	s, client := startWeb(t)
	begin := time.Now()
	get(t, client, "https://web.test/json?a=b", http.StatusOK)
	requests := s.Requests()
	if len(requests) != 1 {
		t.Fatalf("got the requests %v", requests)
	}
	got := requests[0]
	if got.Time.Before(begin) || got.Time.After(time.Now()) || got.Client.Addr().String() != "127.0.0.1" ||
		got.Client.Port() == 0 || got.Method != http.MethodGet || got.URL != "https://web.test/json?a=b" {
		t.Errorf("unexpected request %+v", got)
	}
	if line := got.String(); !strings.HasSuffix(line, got.Client.String()+" GET https://web.test/json?a=b") {
		t.Errorf("unexpected line %q", line)
	}
}

func TestAuthority(t *testing.T) {
	t.Parallel()
	issuer, err := newAuthority()
	if err != nil {
		t.Fatal(err)
	}
	other, err := newAuthority()
	if err != nil {
		t.Fatal(err)
	}
	pool, otherPool := x509.NewCertPool(), x509.NewCertPool()
	for authority, pool := range map[*authority]*x509.CertPool{issuer: pool, other: otherPool} {
		if !pool.AppendCertsFromPEM([]byte(authority.certificatePEM())) {
			t.Fatal("the certificate of an authority is invalid")
		}
	}
	certificatePEM, keyPEM, err := issuer.issuePEM(x509.ExtKeyUsageServerAuth, "web.test", "192.0.2.80", "2001:db8::80")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(certificatePEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("the certificate does not belong to the key: %v", err)
	}
	server, client := x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth
	for _, test := range []struct {
		name  string
		pool  *x509.CertPool
		usage x509.ExtKeyUsage
		time  time.Duration // from now
		valid bool
	}{
		{"web.test", pool, server, 0, true},
		{"192.0.2.80", pool, server, 0, true},
		{"2001:db8::80", pool, server, 0, true},
		{"web.test", pool, server, -clockTolerance / 2, true},
		{"web.test", pool, server, certificateLifetime - time.Hour, true},
		{"web.test", pool, server, certificateLifetime + time.Hour, false},
		{"other.test", pool, server, 0, false},
		{"192.0.2.81", pool, server, 0, false},
		{"web.test", pool, client, 0, false},
		{"web.test", otherPool, server, 0, false}, // Every lab has another authority.
	} {
		_, err := pair.Leaf.Verify(x509.VerifyOptions{
			DNSName: test.name, Roots: test.pool, KeyUsages: []x509.ExtKeyUsage{test.usage},
			CurrentTime: time.Now().Add(test.time),
		})
		if (err == nil) != test.valid {
			t.Errorf("%s in %v: got the error %v, want valid: %v", test.name, test.time, err, test.valid)
		}
	}
}
