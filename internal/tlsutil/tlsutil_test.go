package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadOrGenerateAndHandshake(t *testing.T) {
	dir := t.TempDir()
	srvCfg, certPath, err := LoadOrGenerate(dir)
	if err != nil {
		t.Fatalf("LoadOrGenerate: %v", err)
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("ReadFile cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(srvCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if parsed.IsCA || parsed.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Fatalf("generated cert must be a server leaf, not a signing CA (IsCA=%v KeyUsage=%v)", parsed.IsCA, parsed.KeyUsage)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to parse generated cert PEM")
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- c.(*tls.Conn).Handshake()
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:    pool,
		ServerName: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	_ = conn.Close()
	if err := <-done; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	out := filepath.Join(dir, "exported.pem")
	if _, err := ExportCertPEM(dir, out); err != nil {
		t.Fatalf("ExportCertPEM: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("exported cert missing: %v", err)
	}
}

func TestLoadOrGenerateWithHosts(t *testing.T) {
	hosts, err := ParseHosts("192.168.1.50, NAS.local, 192.168.1.50, fd00::1")
	if err != nil {
		t.Fatalf("ParseHosts: %v", err)
	}
	if len(hosts) != 3 {
		t.Fatalf("expected 3 deduplicated hosts, got %v", hosts)
	}
	if _, err := ParseHosts("bad host/name"); err == nil {
		t.Fatal("expected invalid host to fail")
	}

	dir := t.TempDir()
	if _, _, err := LoadOrGenerate(dir); err != nil {
		t.Fatalf("initial LoadOrGenerate: %v", err)
	}

	cfg, _, err := LoadOrGenerateWithHosts(dir, hosts)
	if err != nil {
		t.Fatalf("LoadOrGenerateWithHosts: %v", err)
	}
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	for _, want := range []string{"localhost", "127.0.0.1", "::1", "192.168.1.50", "nas.local", "fd00::1"} {
		if err := leaf.VerifyHostname(want); err != nil {
			t.Fatalf("expected cert to cover %q: %v", want, err)
		}
	}
	if err := leaf.VerifyHostname("unlisted.example"); err == nil {
		t.Fatal("expected unlisted host to fail verification")
	}
}

func TestLoadOrGenerateWithHostsProtectsCustomCert(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := CertPaths(dir)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	// Same Organization as generated certs to ensure ownership is verified by marker hash, not Subject.
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nas.local", Organization: []string{certOrganization}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"nas.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	origCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	origKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, origCert, 0o644); err != nil {
		t.Fatalf("WriteFile cert: %v", err)
	}
	if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
		t.Fatalf("WriteFile key: %v", err)
	}

	if _, _, err := LoadOrGenerateWithHosts(dir, []string{"nas.local"}); err != nil {
		t.Fatalf("expected matching custom cert to succeed: %v", err)
	}
	// Auto-discovered hosts must never reject or overwrite a user-provided custom cert.
	if _, _, err := LoadOrGenerateWithOptions(dir, CertOptions{AutoHosts: []string{"192.168.1.50", "100.64.0.1"}}); err != nil {
		t.Fatalf("expected custom cert to succeed with AutoHosts: %v", err)
	}
	if _, _, err := LoadOrGenerateWithHosts(dir, []string{"192.168.1.50"}); err == nil {
		t.Fatal("expected error when custom cert does not cover requested hosts")
	}
	afterCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("ReadFile cert: %v", err)
	}
	afterKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile key: %v", err)
	}
	if string(afterCert) != string(origCert) || string(afterKey) != string(origKey) {
		t.Fatal("custom cert and private key must never be overwritten")
	}
}
