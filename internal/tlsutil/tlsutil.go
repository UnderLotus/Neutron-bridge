package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/UnderLotus/Neutron-bridge/internal/store"
)

const certOrganization = "Neutron-bridge"

func CertPaths(dir string) (certPath, keyPath string) {
	return filepath.Join(dir, "tls-cert.pem"), filepath.Join(dir, "tls-key.pem")
}

func managedMarkerPath(dir string) string {
	return filepath.Join(dir, "tls-managed.sha256")
}

func ParseHosts(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		h := strings.TrimSpace(p)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			canon := ip.String()
			if _, ok := seen[canon]; !ok {
				seen[canon] = struct{}{}
				out = append(out, canon)
			}
			continue
		}
		if !isValidHostname(h) {
			return nil, fmt.Errorf("invalid TLS host %q (expected IP address or DNS hostname)", h)
		}
		lower := strings.ToLower(strings.TrimSuffix(h, "."))
		if _, ok := seen[lower]; !ok {
			seen[lower] = struct{}{}
			out = append(out, lower)
		}
	}
	return out, nil
}

func isValidHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// DiscoverLocalHosts collects non-loopback, non-link-local unicast IPs from local
// network interfaces (including LAN and Tailscale 100.x addresses) plus the local
// hostname when valid, for automatic SAN population on self-generated certificates.
func DiscoverLocalHosts() []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(h string) {
		if h == "" {
			return
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}

	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
				continue
			}
			add(ip.String())
		}
	}

	if host, err := os.Hostname(); err == nil {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if isValidHostname(host) && host != "localhost" {
			add(host)
		}
	}
	return out
}

type CertOptions struct {
	// ExtraHosts are user-specified required SANs; custom certs missing them fail closed.
	ExtraHosts []string
	// AutoHosts are auto-discovered local/LAN/Tailscale SANs applied only to bridge-managed
	// self-signed certs and never cause rejection of user-provided custom certs.
	AutoHosts []string
}

func LoadOrGenerate(dir string) (*tls.Config, string, error) {
	return LoadOrGenerateWithOptions(dir, CertOptions{})
}

func LoadOrGenerateWithHosts(dir string, extraHosts []string) (*tls.Config, string, error) {
	return LoadOrGenerateWithOptions(dir, CertOptions{ExtraHosts: extraHosts})
}

func LoadOrGenerateWithOptions(dir string, opts CertOptions) (*tls.Config, string, error) {
	certPath, keyPath := CertPaths(dir)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)

	managedHosts := make([]string, 0, len(opts.ExtraHosts)+len(opts.AutoHosts))
	managedHosts = append(managedHosts, opts.ExtraHosts...)
	managedHosts = append(managedHosts, opts.AutoHosts...)

	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		if err := generate(dir, certPath, keyPath, managedHosts); err != nil {
			return nil, "", err
		}
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("load TLS keypair: %w", err)
	}

	if len(managedHosts) > 0 && len(cert.Certificate) > 0 {
		leaf, parseErr := x509.ParseCertificate(cert.Certificate[0])
		if parseErr != nil {
			return nil, "", fmt.Errorf("parse TLS certificate: %w", parseErr)
		}
		managed := isManagedCert(dir, leaf)
		if managed {
			if !certCoversHosts(leaf, managedHosts) {
				if err := generate(dir, certPath, keyPath, managedHosts); err != nil {
					return nil, "", err
				}
				cert, err = tls.LoadX509KeyPair(certPath, keyPath)
				if err != nil {
					return nil, "", fmt.Errorf("reload regenerated TLS keypair: %w", err)
				}
			}
		} else if len(opts.ExtraHosts) > 0 && !certCoversHosts(leaf, opts.ExtraHosts) {
			return nil, "", fmt.Errorf("existing custom TLS certificate %s does not cover requested hosts %v", certPath, opts.ExtraHosts)
		}
	}

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	return cfg, certPath, nil
}

func ExportCertPEM(dir, outPath string) (string, error) {
	return ExportCertPEMWithHosts(dir, outPath, nil)
}

func ExportCertPEMWithHosts(dir, outPath string, extraHosts []string) (string, error) {
	_, certPath, err := LoadOrGenerateWithHosts(dir, extraHosts)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", fmt.Errorf("read cert: %w", err)
	}
	if outPath == "" {
		return certPath, nil
	}
	if err := store.WriteFileAtomic(outPath, data, 0o644); err != nil {
		return "", err
	}
	return outPath, nil
}

func isManagedCert(dir string, leaf *x509.Certificate) bool {
	marker, err := os.ReadFile(managedMarkerPath(dir))
	if err != nil {
		return false
	}
	sum := sha256.Sum256(leaf.Raw)
	return strings.EqualFold(strings.TrimSpace(string(marker)), hex.EncodeToString(sum[:]))
}

func certCoversHosts(leaf *x509.Certificate, hosts []string) bool {
	for _, h := range hosts {
		if err := leaf.VerifyHostname(h); err != nil {
			return false
		}
	}
	return true
}

func generate(dir, certPath, keyPath string, extraHosts []string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ECDSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}

	dnsNames := []string{"localhost"}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, h := range extraHosts {
		if ip := net.ParseIP(h); ip != nil {
			dup := false
			for _, existing := range ips {
				if existing.Equal(ip) {
					dup = true
					break
				}
			}
			if !dup {
				ips = append(ips, ip)
			}
			continue
		}
		lower := strings.ToLower(strings.TrimSuffix(h, "."))
		if !slices.Contains(dnsNames, lower) {
			dnsNames = append(dnsNames, lower)
		}
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Neutron-bridge",
			Organization: []string{certOrganization},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := store.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write TLS key: %w", err)
	}
	if err := store.WriteFileAtomic(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write TLS cert: %w", err)
	}
	sum := sha256.Sum256(der)
	if err := store.WriteFileAtomic(managedMarkerPath(dir), []byte(hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		return fmt.Errorf("write TLS managed marker: %w", err)
	}
	return nil
}
