package acme

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Storage persists ACME account keys and issued certificates on disk.
type Storage struct {
	Dir string
}

// NewStorage creates a Storage rooted at dir.
func NewStorage(dir string) *Storage {
	return &Storage{Dir: dir}
}

// ensureDirs creates the required directory structure.
func (s *Storage) ensureDirs() error {
	dirs := []string{
		s.Dir,
		filepath.Join(s.Dir, "certs"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return fmt.Errorf("mkdir %q: %w", d, err)
		}
	}
	return nil
}

// AccountKeyPath returns the path for the account private key.
func (s *Storage) AccountKeyPath() string {
	return filepath.Join(s.Dir, "account.key")
}

// AccountPath returns the path for the account metadata.
func (s *Storage) AccountPath() string {
	return filepath.Join(s.Dir, "account.json")
}

// CertDir returns the directory for a specific domain's certificate files.
func (s *Storage) CertDir(domain string) string {
	return filepath.Join(s.Dir, "certs", domain)
}

// CertPath returns the path for a domain's certificate PEM.
func (s *Storage) CertPath(domain string) string {
	return filepath.Join(s.CertDir(domain), "cert.pem")
}

// ChainPath returns the path for a domain's certificate chain PEM.
func (s *Storage) ChainPath(domain string) string {
	return filepath.Join(s.CertDir(domain), "chain.pem")
}

// KeyPath returns the path for a domain's private key PEM.
func (s *Storage) KeyPath(domain string) string {
	return filepath.Join(s.CertDir(domain), "key.pem")
}

// MetaPath returns the path for a domain's renewal metadata.
func (s *Storage) MetaPath(domain string) string {
	return filepath.Join(s.CertDir(domain), "meta.json")
}

// SaveAccountKey writes the account private key to disk (PKCS#8, unencrypted PEM).
func (s *Storage) SaveAccountKey(key *ecdsa.PrivateKey) error {
	if err := s.ensureDirs(); err != nil {
		return err
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal account key: %w", err)
	}

	keyBlock := &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}
	keyPEM := pem.EncodeToMemory(keyBlock)

	if err := os.WriteFile(s.AccountKeyPath(), keyPEM, 0o600); err != nil {
		return fmt.Errorf("write account key: %w", err)
	}
	return nil
}

// LoadAccountKey reads the account private key from disk.
func (s *Storage) LoadAccountKey() (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(s.AccountKeyPath())
	if err != nil {
		return nil, fmt.Errorf("read account key: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in account key")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse account key: %w", err)
	}

	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("account key is not an ECDSA key")
	}
	return ecKey, nil
}

// SaveAccountMetadata writes account registration metadata to disk.
func (s *Storage) SaveAccountMetadata(uri string, contact []string) error {
	if err := s.ensureDirs(); err != nil {
		return err
	}

	meta := struct {
		URI      string    `json:"uri"`
		Contact  []string  `json:"contact"`
		Registered time.Time `json:"registered"`
	}{
		URI:       uri,
		Contact:   contact,
		Registered: time.Now(),
	}

	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal account metadata: %w", err)
	}

	if err := os.WriteFile(s.AccountPath(), data, 0o600); err != nil {
		return fmt.Errorf("write account metadata: %w", err)
	}
	return nil
}

// SaveCertificate writes a certificate, chain, and key to disk.
func (s *Storage) SaveCertificate(cert *Certificate) error {
	if err := s.ensureDirs(); err != nil {
		return err
	}

	certDir := s.CertDir(cert.Domain)
	if err := os.MkdirAll(certDir, 0o750); err != nil {
		return fmt.Errorf("mkdir cert dir: %w", err)
	}

	// Write certificate PEM
	if err := os.WriteFile(s.CertPath(cert.Domain), []byte(cert.CertPEM), 0o644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}

	// Write chain PEM
	if cert.ChainPEM != "" {
		if err := os.WriteFile(s.ChainPath(cert.Domain), []byte(cert.ChainPEM), 0o644); err != nil {
			return fmt.Errorf("write chain: %w", err)
		}
	}

	// Write private key PEM
	if err := os.WriteFile(s.KeyPath(cert.Domain), []byte(cert.KeyPEM), 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}

	// Write renewal metadata
	meta := CertMeta{
		Domain:     cert.Domain,
		NotAfter:   cert.NotAfter,
		IssuedAt:   cert.IssuedAt,
		RenewAt:    cert.NotAfter.Add(-30 * 24 * time.Hour), // renew 30 days before expiry
		OrderURI:   cert.OrderURI,
	}
	if err := s.saveMeta(cert.Domain, meta); err != nil {
		return fmt.Errorf("save cert metadata: %w", err)
	}

	return nil
}

// CertMeta is the per-certificate renewal metadata.
type CertMeta struct {
	Domain   string    `json:"domain"`
	NotAfter time.Time `json:"not_after"`
	IssuedAt time.Time `json:"issued_at"`
	RenewAt  time.Time `json:"renew_at"`
	OrderURI string    `json:"order_uri,omitempty"`
}

func (s *Storage) saveMeta(domain string, meta CertMeta) error {
	if err := s.ensureDirs(); err != nil {
		return err
	}
	certDir := s.CertDir(domain)
	if err := os.MkdirAll(certDir, 0o750); err != nil {
		return fmt.Errorf("mkdir cert dir: %w", err)
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal cert metadata: %w", err)
	}
	return os.WriteFile(s.MetaPath(domain), data, 0o600)
}

// LoadMeta loads the renewal metadata for a domain.
func (s *Storage) LoadMeta(domain string) (*CertMeta, error) {
	data, err := os.ReadFile(s.MetaPath(domain))
	if err != nil {
		return nil, fmt.Errorf("read cert metadata: %w", err)
	}

	var meta CertMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parse cert metadata: %w", err)
	}
	return &meta, nil
}

// ListCerts returns all domains that have certificates stored.
func (s *Storage) ListCerts() ([]string, error) {
	certsDir := filepath.Join(s.Dir, "certs")
	entries, err := os.ReadDir(certsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read certs dir: %w", err)
	}

	var domains []string
	for _, entry := range entries {
		if entry.IsDir() {
			domains = append(domains, entry.Name())
		}
	}
	return domains, nil
}

// NeedsRenewal checks if a certificate should be renewed based on its metadata.
func (s *Storage) NeedsRenewal(domain string) (bool, time.Duration, error) {
	meta, err := s.LoadMeta(domain)
	if err != nil {
		return false, 0, err
	}

	now := time.Now()
	if now.After(meta.RenewAt) {
		remaining := time.Until(meta.NotAfter)
		return true, remaining, nil
	}
	return false, time.Until(meta.NotAfter), nil
}

// CertExists checks if certificate files exist for a domain.
func (s *Storage) CertExists(domain string) bool {
	_, err := os.Stat(s.CertPath(domain))
	return err == nil
}

// KeyExists checks if the account key exists.
func (s *Storage) KeyExists() bool {
	_, err := os.Stat(s.AccountKeyPath())
	return err == nil
}

// AccountURIExists checks if account metadata exists.
func (s *Storage) AccountURIExists() bool {
	_, err := os.Stat(s.AccountPath())
	return err == nil
}

// LoadAccountURI loads the registered account URI.
func (s *Storage) LoadAccountURI() (string, error) {
	data, err := os.ReadFile(s.AccountPath())
	if err != nil {
		return "", fmt.Errorf("read account metadata: %w", err)
	}

	var meta struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return "", fmt.Errorf("parse account metadata: %w", err)
	}
	return meta.URI, nil
}

// LoadAccountContact loads the account contact emails.
func (s *Storage) LoadAccountContact() ([]string, error) {
	data, err := os.ReadFile(s.AccountPath())
	if err != nil {
		return nil, fmt.Errorf("read account metadata: %w", err)
	}

	var meta struct {
		Contact []string `json:"contact"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parse account metadata: %w", err)
	}
	return meta.Contact, nil
}
