package services

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/netip"
	"time"
)

const (
	// certificateLifetime is longer than any test.
	certificateLifetime = 7 * 24 * time.Hour
	// clockTolerance is how much the clock can be set back before the certificates become invalid.
	clockTolerance = time.Hour
)

// authority is a certificate authority that exists only as long as the lab.
type authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

func newAuthority() (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := newCertificateTemplate("pallium test lab")
	template.IsCA = true
	template.BasicConstraintsValid = true
	template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	content, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(content)
	if err != nil {
		return nil, err
	}
	return &authority{certificate, key}, nil
}

// newCertificateTemplate leaves the serial number to the library, which chooses a random one.
func newCertificateTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-clockTolerance),
		NotAfter:  time.Now().Add(certificateLifetime),
	}
}

func (a *authority) certificatePEM() string { return encodePEM("CERTIFICATE", a.certificate.Raw) }

// issue creates a certificate for a server with the given names, which can be IP addresses, or for a client.
func (a *authority) issue(usage x509.ExtKeyUsage, names ...string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := newCertificateTemplate(names[0])
	template.KeyUsage = x509.KeyUsageDigitalSignature
	template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	for _, name := range names {
		if address, err := netip.ParseAddr(name); err == nil {
			template.IPAddresses = append(template.IPAddresses, address.AsSlice())
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	content, err := x509.CreateCertificate(rand.Reader, template, a.certificate, key.Public(), a.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{content}, PrivateKey: key}, nil
}

// issuePEM does the same as issue for programs that read the certificate and its private key from files.
func (a *authority) issuePEM(usage x509.ExtKeyUsage, names ...string) (certificate, key string, err error) {
	pair, err := a.issue(usage, names...)
	if err != nil {
		return "", "", err
	}
	content, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return "", "", err
	}
	return encodePEM("CERTIFICATE", pair.Certificate[0]), encodePEM("PRIVATE KEY", content), nil
}

func encodePEM(blockType string, content []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: content}))
}
