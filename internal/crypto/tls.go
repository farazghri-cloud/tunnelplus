package crypto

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
	"strings"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
)

// GenerateToken returns a cryptographically random 32-byte hex string (64 hex chars).
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// EnsureHubCertificate loads or auto-generates an ECDSA P-256 TLS certificate and returns
// the tls.Certificate along with its SHA-256 fingerprint pin (hex).
func EnsureHubCertificate(cfg config.TLSConfig) (tls.Certificate, string, error) {
	_, certErr := os.Stat(cfg.CertFile)
	_, keyErr := os.Stat(cfg.KeyFile)

	if os.IsNotExist(certErr) || os.IsNotExist(keyErr) {
		if !cfg.AutoCert {
			return tls.Certificate{}, "", fmt.Errorf("TLS cert/key not found (%s, %s) and auto_cert is disabled", cfg.CertFile, cfg.KeyFile)
		}
		if err := GenerateSelfSignedCert(cfg.CertFile, cfg.KeyFile, cfg.SNI); err != nil {
			return tls.Certificate{}, "", fmt.Errorf("generate self-signed cert: %w", err)
		}
	}

	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("load TLS keypair: %w", err)
	}
	pin, err := CertPinFromTLSCert(cert)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, pin, nil
}

// GenerateSelfSignedCert creates an ECDSA P-256 self-signed certificate valid for 10 years.
func GenerateSelfSignedCert(certPath, keyPath, sni string) error {
	if sni == "" {
		sni = "www.cloudflare.com"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}

	notBefore := time.Now().Add(-1 * time.Hour)
	notAfter := notBefore.Add(10 * 365 * 24 * time.Hour)

	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   sni,
			Organization: []string{"Cloud Edge Network"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(sni); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else {
		tmpl.DNSNames = append(tmpl.DNSNames, sni)
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

// CertPinFromFile computes the SHA-256 fingerprint (lowercase hex) of a PEM certificate file.
func CertPinFromFile(certPath string) (string, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("no PEM block found in certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// CertPinFromTLSCert computes the SHA-256 fingerprint (lowercase hex) of the leaf certificate.
func CertPinFromTLSCert(cert tls.Certificate) (string, error) {
	if len(cert.Certificate) == 0 {
		return "", errors.New("empty certificate chain")
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:]), nil
}

// BuildHubTLSConfig creates a hardened TLS 1.3 server configuration.
func BuildHubTLSConfig(cert tls.Certificate, nextProtos []string) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
	}
}

// BuildNodeTLSConfig creates a hardened TLS 1.3 client configuration with optional SHA-256 cert pinning.
func BuildNodeTLSConfig(cfg config.TLSConfig, nextProtos []string) *tls.Config {
	pin := strings.ToLower(strings.TrimSpace(cfg.CertPin))
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: cfg.SNI,
		NextProtos: nextProtos,
	}

	if pin != "" {
		// Pinning verifies the exact leaf certificate SHA-256 hash, making MITM impossible
		// even when the hub uses a self-signed certificate.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != pin {
				return fmt.Errorf("TLS cert_pin mismatch: got %s, expected %s", got, pin)
			}
			return nil
		}
	} else {
		tlsCfg.InsecureSkipVerify = cfg.InsecureSkipVerify
	}

	return tlsCfg
}
