package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sync"
	"time"
)

// CertType is the type of certificate.
type CertType string

const (
	CertTypeServer CertType = "server"
	CertTypeClient CertType = "client"
	CertTypeCA     CertType = "ca"
)

// Config is the PKI configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	CACertPath     string `json:"ca_cert_path"`      // CA certificate path
	CAKeyPath      string `json:"ca_key_path"`       // CA private key path
	CertDir        string `json:"cert_dir"`          // Certificate storage directory
	DefaultValidity int   `json:"default_validity"`  // Default certificate validity (days)
}

// Manager is the PKI manager.
type Manager struct {
	mu      sync.RWMutex
	config  Config
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	certs   map[string]*x509.Certificate // cert serial -> certificate
	revoked map[string]bool              // serial -> revoked
}

// NewManager creates a PKI manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:  config,
		certs:   make(map[string]*x509.Certificate),
		revoked: make(map[string]bool),
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the PKI configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// LoadCA loads the CA certificate and key.
func (m *Manager) LoadCA() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.config.CACertPath == "" || m.config.CAKeyPath == "" {
		return fmt.Errorf("CA certificate or key path not configured")
	}

	// Load CA certificate
	certPEM, err := os.ReadFile(m.config.CACertPath)
	if err != nil {
		return fmt.Errorf("read CA certificate: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("no PEM block in CA certificate")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA certificate: %w", err)
	}

	// Load CA key
	keyPEM, err := os.ReadFile(m.config.CAKeyPath)
	if err != nil {
		return fmt.Errorf("read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("no PEM block in CA key")
	}
	caKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA key: %w", err)
	}

	caKeyEC, ok := caKey.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("CA key is not ECDSA")
	}

	m.caCert = caCert
	m.caKey = caKeyEC
	return nil
}

// GenerateCA generates a new CA certificate and key.
func (m *Manager) GenerateCA(commonName string) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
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

	m.caCert = cert
	m.caKey = key
	return key, cert, nil
}

// IssueCertificate issues a certificate signed by the CA.
func (m *Manager) IssueCertificate(serial string, commonName string, certType CertType, validityDays int) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.caCert == nil || m.caKey == nil {
		return nil, nil, fmt.Errorf("CA certificate not loaded")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	notAfter := time.Now().Add(time.Duration(validityDays) * 24 * time.Hour)

	template := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes([]byte(serial)),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:   time.Now(),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, m.caCert, &key.PublicKey, m.caKey)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, err
	}

	m.certs[serial] = cert
	return cert, key, nil
}

// RevokeCertificate revokes a certificate by serial number.
func (m *Manager) RevokeCertificate(serial string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.certs[serial]; !ok {
		return fmt.Errorf("certificate %q not found", serial)
	}

	m.revoked[serial] = true
	return nil
}

// IsRevoked checks if a certificate is revoked.
func (m *Manager) IsRevoked(serial string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revoked[serial]
}

// GetCertificate returns a certificate by serial number.
func (m *Manager) GetCertificate(serial string) (*x509.Certificate, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cert, ok := m.certs[serial]
	return cert, ok
}

// Certificates returns all certificates.
func (m *Manager) Certificates() []*x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*x509.Certificate, 0, len(m.certs))
	for _, cert := range m.certs {
		out = append(out, cert)
	}
	return out
}

// Count returns the number of certificates.
func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.certs)
}