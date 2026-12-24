package vm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newTestHarness returns a harness with an empty cache directory.
func newTestHarness(t *testing.T) *Harness {
	t.Helper()
	t.Setenv(CacheEnv, t.TempDir())
	h, err := NewHarness(t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func checksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestFetch(t *testing.T) {
	content := bytes.Repeat([]byte("0123456789"), 1000)
	var requests atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(content))
	})
	// The first response is incomplete.
	mux.HandleFunc("/interrupted", func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Length", "10000")
			w.Write(content[:4000])
			panic(http.ErrAbortHandler)
		}
		if got := r.Header.Get("Range"); got != "bytes=4000-" {
			t.Errorf("Range = %q, want the rest of the file", got)
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(content))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	tests := []struct {
		path         string
		sha256       string
		wantRequests int32
		wantErr      string
	}{
		{"/file", checksum(content), 1, ""},
		{"/interrupted", checksum(content), 2, ""},
		{"/file", checksum([]byte("other content")), 1, "checksum"},
		{"/missing", checksum(content), 0, "404"},
	}
	for _, test := range tests {
		t.Run(test.path+" "+test.wantErr, func(t *testing.T) {
			h := newTestHarness(t)
			requests.Store(0)
			d := download{URL: server.URL + test.path, SHA256: test.sha256}
			// The second call must use the cache, or fail again.
			for range 2 {
				path, err := h.fetch(t.Context(), d)
				if test.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), test.wantErr) {
						t.Fatalf("error = %v, want %q", err, test.wantErr)
					}
					if n := requests.Load(); n != test.wantRequests {
						t.Fatalf("%d requests, want %d, because trying again cannot help", n, test.wantRequests)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
					t.Fatalf("content differs (%d bytes), error: %v", len(got), err)
				}
			}
			if n := requests.Load(); n != test.wantRequests {
				t.Errorf("%d requests, want %d", n, test.wantRequests)
			}
		})
	}
}
