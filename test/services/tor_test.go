package services

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"path/filepath"
	"strings"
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

// TestTorCertificate checks the certificate of an authority in the same way as Tor does.
func TestTorCertificate(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	identity, err := newTorKey(filepath.Join(directory, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	signing, err := newTorKey(filepath.Join(directory, "signing"))
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := torCertificate(identity, signing, netip.MustParseAddrPort("192.0.2.1:7000"))
	if err != nil {
		t.Fatal(err)
	}
	const wantStart = "dir-key-certificate-version 3\ndir-address 192.0.2.1:7000\nfingerprint "
	if !strings.HasPrefix(certificate, wantStart+torFingerprint(&identity.PublicKey)+"\n") {
		t.Errorf("unexpected start of the certificate:\n%s", certificate)
	}

	// The blocks are both public keys, the signature of the identity, and that of everything in front of the last one.
	var keys []*rsa.PublicKey
	var signatures [][]byte
	for rest := []byte(certificate); ; {
		block, after := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = after
		if block.Type != "RSA PUBLIC KEY" {
			signatures = append(signatures, block.Bytes)
			continue
		}
		key, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	if len(keys) != 2 || !keys[0].Equal(&identity.PublicKey) || !keys[1].Equal(&signing.PublicKey) || len(signatures) != 2 {
		t.Fatalf("unexpected keys or signatures in the certificate:\n%s", certificate)
	}
	const signature = "-----BEGIN SIGNATURE-----\n"
	signed, _, _ := strings.Cut(certificate, signature)
	for i, content := range []string{string(x509.MarshalPKCS1PublicKey(keys[0])), signed} {
		digest := sha1.Sum([]byte(content))
		if err := rsa.VerifyPKCS1v15(keys[1-i], crypto.Hash(0), digest[:], signatures[i]); err != nil {
			t.Errorf("signature %d: %v", i+1, err)
		}
	}
}
