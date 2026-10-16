package certs

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// CertBundle holds the generated TLS artifacts for the webhook server.
type CertBundle struct {
	CACertPEM     []byte
	CAKeyPEM      []byte
	ServerCertPEM []byte
	ServerKeyPEM  []byte
}

// CABundleBase64 returns the base64-encoded CA certificate for MutatingWebhookConfiguration.
func (c *CertBundle) CABundleBase64() string {
	return base64.StdEncoding.EncodeToString(c.CACertPEM)
}

// SaveToDir writes the certificate bundle files to the given directory.
func (c *CertBundle) SaveToDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating certs directory: %w", err)
	}

	files := map[string][]byte{
		"ca.crt":  c.CACertPEM,
		"ca.key":  c.CAKeyPEM,
		"tls.crt": c.ServerCertPEM,
		"tls.key": c.ServerKeyPEM,
	}

	for name, data := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}

	return nil
}

// GenerateWebhookCertificates generates a CA and a signed server certificate with
// Kubernetes in-cluster SANs for the webhook service.
func GenerateWebhookCertificates(serviceName, namespace string, extraSANs []string) (*CertBundle, error) {
	// 1. Generate Root CA
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generating CA private key: %w", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	caSerial, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("generating CA serial number: %w", err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("%s-ca", serviceName),
			Organization: []string{"Kyverno Admission Lab"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caBytes, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("creating CA certificate: %w", err)
	}

	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caBytes})
	caKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(caKey),
	})

	// 2. Generate Webhook Server Certificate
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generating server private key: %w", err)
	}

	serverSerial, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("generating server serial number: %w", err)
	}

	dnsNames := []string{
		serviceName,
		fmt.Sprintf("%s.%s", serviceName, namespace),
		fmt.Sprintf("%s.%s.svc", serviceName, namespace),
		fmt.Sprintf("%s.%s.svc.cluster.local", serviceName, namespace),
		"localhost",
	}
	dnsNames = append(dnsNames, extraSANs...)

	serverTemplate := &x509.Certificate{
		SerialNumber: serverSerial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("%s.%s.svc", serviceName, namespace),
			Organization: []string{"Kyverno Admission Lab"},
		},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	serverBytes, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("creating server certificate: %w", err)
	}

	serverCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverBytes})
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(serverKey),
	})

	// Sanity verify certificate verification against CA
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caCertPEM) {
		return nil, fmt.Errorf("failed to append CA cert to pool")
	}

	serverCert, err := x509.ParseCertificate(serverBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing generated server cert: %w", err)
	}

	opts := x509.VerifyOptions{
		DNSName: fmt.Sprintf("%s.%s.svc", serviceName, namespace),
		Roots:   roots,
	}
	if _, err := serverCert.Verify(opts); err != nil {
		return nil, fmt.Errorf("verifying generated certificate against CA: %w", err)
	}

	return &CertBundle{
		CACertPEM:     bytes.TrimSpace(caCertPEM),
		CAKeyPEM:      bytes.TrimSpace(caKeyPEM),
		ServerCertPEM: bytes.TrimSpace(serverCertPEM),
		ServerKeyPEM:  bytes.TrimSpace(serverKeyPEM),
	}, nil
}
