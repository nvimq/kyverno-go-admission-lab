package certs

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateWebhookCertificates(t *testing.T) {
	serviceName := "test-webhook"
	namespace := "test-ns"

	bundle, err := GenerateWebhookCertificates(serviceName, namespace, []string{"custom-san.internal"})
	if err != nil {
		t.Fatalf("GenerateWebhookCertificates failed: %v", err)
	}

	if len(bundle.CACertPEM) == 0 {
		t.Error("CACertPEM is empty")
	}
	if len(bundle.CAKeyPEM) == 0 {
		t.Error("CAKeyPEM is empty")
	}
	if len(bundle.ServerCertPEM) == 0 {
		t.Error("ServerCertPEM is empty")
	}
	if len(bundle.ServerKeyPEM) == 0 {
		t.Error("ServerKeyPEM is empty")
	}

	if b64 := bundle.CABundleBase64(); len(b64) == 0 {
		t.Error("CABundleBase64 returned empty string")
	}

	// Verify certificate attributes
	block, _ := pem.Decode(bundle.ServerCertPEM)
	if block == nil {
		t.Fatal("failed to decode server cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	expectedSANs := []string{
		"test-webhook",
		"test-webhook.test-ns",
		"test-webhook.test-ns.svc",
		"test-webhook.test-ns.svc.cluster.local",
		"localhost",
		"custom-san.internal",
	}

	for _, san := range expectedSANs {
		found := false
		for _, s := range cert.DNSNames {
			if s == san {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected SAN %q in server cert, got: %v", san, cert.DNSNames)
		}
	}

	// Test SaveToDir
	tmpDir, err := os.MkdirTemp("", "certs-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })

	if err := bundle.SaveToDir(tmpDir); err != nil {
		t.Fatalf("SaveToDir failed: %v", err)
	}

	for _, name := range []string{"ca.crt", "ca.key", "tls.crt", "tls.key"} {
		path := filepath.Join(tmpDir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("expected file %s to exist: %v", name, err)
		} else if info.Size() == 0 {
			t.Errorf("file %s is empty", name)
		}
	}
}
