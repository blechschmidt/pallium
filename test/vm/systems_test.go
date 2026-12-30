package vm

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchChecksum(t *testing.T) {
	sum := strings.Repeat("0123456789abcdef", 4)
	responses := map[string]string{
		"/coreutils": sum + "  image.qcow2\n",
		"/binary":    sum + " *image.qcow2\n",
		"/centos":    "# image.qcow2: 1234 bytes\nSHA256 (image.qcow2) = " + sum + "\n",
		"/two":       sum + "  image.qcow2\n" + sum + "  other.qcow2\n",
		"/short":     sum[1:] + "  image.qcow2\n",
		"/sha512":    "SHA512 (image.qcow2) = " + sum + sum + "\n",
		"/html":      "<html>Sorry</html>\n",
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, ok := responses[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(response))
	}))
	defer server.Close()

	for _, path := range []string{"/coreutils", "/binary", "/centos"} {
		if got, err := fetchChecksumOnce(t.Context(), server.URL+path); err != nil || got != sum {
			t.Errorf("%s: got %q and the error %v", path, got, err)
		}
	}
	for _, path := range []string{"/two", "/short", "/sha512", "/html"} {
		if got, err := fetchChecksumOnce(t.Context(), server.URL+path); err == nil || !strings.Contains(err.Error(), "does not contain exactly one checksum") {
			t.Errorf("%s: got %q and the error %v", path, got, err)
		}
	}
	if _, err := fetchChecksumOnce(t.Context(), server.URL+"/missing"); err == nil || !strings.HasSuffix(err.Error(), ": 404 Not Found") {
		t.Errorf("got the error %v for a missing file", err)
	}
}
