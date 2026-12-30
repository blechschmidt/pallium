package vm

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSeedServer(t *testing.T) {
	keys, err := newImageKeys()
	if err != nil {
		t.Fatal(err)
	}
	var seedURL string
	s, err := startSeedServer("test-instance", func(url string) (*cloudConfig, error) {
		seedURL = url
		return newProvisioning(keys, url)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	if s.url != seedURL+"/" {
		t.Errorf("URL = %q, but the guest gets %q", s.url, seedURL)
	}
	get := func(url string) (int, string) {
		t.Helper()
		resp, err := http.Get(strings.Replace(url, "10.0.2.2", "127.0.0.1", 1))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}

	if status, body := get(s.url + "meta-data"); status != 200 || !strings.Contains(body, "instance-id: test-instance\n") {
		t.Errorf("meta-data: %d %q", status, body)
	}
	if status, _ := get(s.url + "vendor-data"); status != 200 {
		t.Errorf("vendor-data: %d", status)
	}
	// Without the secret path, the server does not reveal anything.
	base := s.url[:strings.LastIndex(strings.TrimSuffix(s.url, "/"), "/")]
	if status, _ := get(base + "/user-data"); status != 404 {
		t.Errorf("user-data without the secret path: %d, want 404", status)
	}

	status, body := get(s.url + "user-data")
	config, ok := strings.CutPrefix(body, "#cloud-config\n")
	if status != 200 || !ok {
		t.Fatalf("user-data: %d %q", status, body)
	}
	var decoded cloudConfig
	if err := json.Unmarshal([]byte(config), &decoded); err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string)
	for _, f := range decoded.WriteFiles {
		files[f.Path] = f.Permissions
	}
	for path, permissions := range map[string]string{
		"/opt/pallium-test/provision.sh": "0755",
		"/opt/pallium-test/packages.txt": "0644",
		"/opt/pallium-test/programs.txt": "0644",
		"/opt/pallium-test/apt-snapshot": "0644",
	} {
		if files[path] != permissions {
			t.Errorf("permissions of %s = %q, want %q", path, files[path], permissions)
		}
	}
	if got := decoded.RunCommands; len(got) != 1 || got[0][1] != seedURL {
		t.Errorf("commands = %q", got)
	}
}
