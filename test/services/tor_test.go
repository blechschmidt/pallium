package services

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// The key and its fingerprint are from a relay whose files Tor has created itself.
const (
	torIdentityKey = `-----BEGIN RSA PUBLIC KEY-----
MIGJAoGBALlm+LSc8/l4AploO+ds42iQWeLMXmsFh9xWkkelV3NW/y30uTobIbk2
NSiHWwDsk6jzPkrTn+NkC/uoYrFvR58oc5ezFtb5Q55L3LdlKUvvzl3w2SAlpbVv
yfYaGlL2+5G5tqtVo7HtF6UPMjKLIuRBh6NoXpSLTPSX7mEPqtRHAgMBAAE=
-----END RSA PUBLIC KEY-----`
	torIdentityFingerprint = "2F401199CB16791F8E0563F39493B0B67CD92C13"
)

func TestTorFingerprint(t *testing.T) {
	t.Parallel()
	block, _ := pem.Decode([]byte(torIdentityKey))
	key, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := torFingerprint(key); got != torIdentityFingerprint {
		t.Errorf("got the fingerprint %s, want %s", got, torIdentityFingerprint)
	}
}

func TestReadTorIdentity(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "certificate")
	for content, want := range map[string]string{
		"dir-key-certificate-version 3\nfingerprint ABCDEF\ndir-key-published 2026-12-24\n": "ABCDEF",
		"dir-key-certificate-version 3\n": "",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := readTorIdentity(path); got != want || (err == nil) != (want != "") {
			t.Errorf("got the fingerprint %q and the error %v, want %q", got, err, want)
		}
	}
}
