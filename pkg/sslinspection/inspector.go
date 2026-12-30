package sslinspection

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// Mode is the SSL inspection mode.
type Mode string

const (
	ModeDisabled Mode = "disabled"
	ModeSNIOnly  Mode = "sni_only"
	ModeMITM     Mode = "mitm"
)

// Config is the SSL inspection configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	Mode           Mode   `json:"mode"`
	CACertPEM      string `json:"ca_cert_pem,omitempty"`
	CAKeyPEM       string `json:"ca_key_pem,omitempty"`
	TLS12          bool   `json:"tls12"`
	TLS13          bool   `json:"tls13"`
	ExemptDomains  []string `json:"exempt_domains"`  // pinning exceptions
	CacheCerts     bool   `json:"cache_certs"`     // cache generated certs
}

// Inspector performs SSL inspection (MITM decryption/re-encryption).
type Inspector struct {
	mu      sync.RWMutex
	config  Config
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	certCache map[string][]byte // domain -> generated cert PEM
}

// NewInspector creates an SSL inspector.
func NewInspector(config Config) *Inspector {
	return &Inspector{
		config:     config,
		certCache:  make(map[string][]byte),
	}
}

// Config returns the current config.
func (i *Inspector) Config() Config {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.config
}

// UpdateConfig replaces the inspection configuration.
func (i *Inspector) UpdateConfig(config Config) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.config = config
	if config.Mode == ModeDisabled {
		i.caCert = nil
		i.caKey = nil
		return
	}
	// If CA cert provided, load it; otherwise will be auto-generated
	if config.CACertPEM != "" && config.CAKeyPEM != "" {
		i.loadCA(config.CACertPEM, config.CAKeyPEM)
	}
}

// loadCA loads the CA certificate and key from PEM.
func (i *Inspector) loadCA(certPEM, keyPEM string) error {
	certBlock, _ := pem.Decode([]byte(certPEM))
	if certBlock == nil {
		return fmt.Errorf("no PEM block in CA cert")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}

	keyBlock, _ := pem.Decode([]byte(keyPEM))
	if keyBlock == nil {
		return fmt.Errorf("no PEM block in CA key")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA key: %w", err)
	}

	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("CA key is not ECDSA")
	}

	i.caCert = cert
	i.caKey = ecKey
	return nil
}

// GenerateCACert generates a self-signed CA certificate for SSL inspection.
func GenerateCACert(commonName string) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}

// CACertPEM returns the CA certificate in PEM format.
func (i *Inspector) CACertPEM() (string, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.caCert == nil {
		return "", fmt.Errorf("no CA certificate configured")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.caCert.Raw})), nil
}

// CAKeyPEM returns the CA private key in PEM format.
func (i *Inspector) CAKeyPEM() (string, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.caKey == nil {
		return "", fmt.Errorf("no CA key configured")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(i.caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}

// GenerateCert generates a certificate for a domain (signed by CA).
func (i *Inspector) GenerateCert(domain string) ([]byte, error) {
	i.mu.RLock()
	if cached, ok := i.certCache[domain]; ok && i.config.CacheCerts {
		defer i.mu.RUnlock()
		return cached, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()

	// Double-check cache after acquiring write lock
	if cached, ok := i.certCache[domain]; ok && i.config.CacheCerts {
		return cached, nil
	}

	if i.caCert == nil || i.caKey == nil {
		return nil, fmt.Errorf("CA certificate not configured")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName: domain,
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(24 * time.Hour), // short-lived certs
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{domain},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, i.caCert, &key.PublicKey, i.caKey)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if i.config.CacheCerts {
		i.certCache[domain] = certPEM
	}
	return certPEM, nil
}

// IsExempt checks if a domain is exempt from SSL inspection.
func (i *Inspector) IsExempt(domain string) bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	domain = strings.ToLower(domain)
	for _, exempt := range i.config.ExemptDomains {
		if strings.ToLower(exempt) == domain {
			return true
		}
	}
	return false
}

// Mode returns the current inspection mode.
func (i *Inspector) Mode() Mode {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.config.Mode
}

var _ = net.IPv4zero
