package acme

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"sync"
	"time"
)

// RenewalManager handles automatic certificate renewal.
type RenewalManager struct {
	client       *Client
	storage      *Storage
	mu           sync.RWMutex
	running      bool
	interval     time.Duration
	renewBefore  time.Duration
	onRenewed    func(domain string, cert *Certificate)
}

// RenewalConfig holds configuration for the renewal manager.
type RenewalConfig struct {
	RenewBefore   time.Duration // how long before expiry to renew (default 30 days)
	CheckInterval time.Duration // how often to check for renewals (default 24 hours)
}

// DefaultRenewalConfig returns sensible defaults.
func DefaultRenewalConfig() RenewalConfig {
	return RenewalConfig{
		RenewBefore:   30 * 24 * time.Hour,
		CheckInterval: 24 * time.Hour,
	}
}

// NewRenewalManager creates a new renewal manager.
func NewRenewalManager(client *Client, storage *Storage, config RenewalConfig) *RenewalManager {
	return &RenewalManager{
		client:      client,
		storage:     storage,
		interval:    config.CheckInterval,
		renewBefore: config.RenewBefore,
	}
}

// SetRenewedCallback sets a callback invoked when a certificate is successfully renewed.
func (m *RenewalManager) SetRenewedCallback(fn func(domain string, cert *Certificate)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onRenewed = fn
}

// Start begins the renewal loop. Blocks until stopCh is closed.
func (m *RenewalManager) Start(stopCh <-chan struct{}) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return fmt.Errorf("renewal manager already running")
	}
	m.running = true
	m.mu.Unlock()

	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	// Run an immediate check on start
	m.checkAll()

	for {
		select {
		case <-ticker.C:
			m.checkAll()
		case <-stopCh:
			m.mu.Lock()
			m.running = false
			m.mu.Unlock()
			return nil
		}
	}
}

// Running returns whether the renewal manager is running.
func (m *RenewalManager) Running() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// checkAll checks all stored certificates and renews any that need it.
func (m *RenewalManager) checkAll() {
	domains, err := m.storage.ListCerts()
	if err != nil {
		return
	}

	for _, domain := range domains {
		if err := m.checkAndRenew(domain); err != nil {
			_ = err
		}
	}
}

// checkAndRenew checks a single certificate and renews if needed.
func (m *RenewalManager) checkAndRenew(domain string) error {
	m.mu.RLock()
	running := m.running
	client := m.client
	storage := m.storage
	m.mu.RUnlock()

	if !running {
		return nil
	}

	needsRenew, _, err := storage.NeedsRenewal(domain)
	if err != nil {
		return err
	}

	if !needsRenew {
		return nil
	}

	cert, err := m.renewCertificate(domain, client, storage)
	if err != nil {
		return fmt.Errorf("renew %s: %w", domain, err)
	}

	m.mu.Lock()
	if m.onRenewed != nil {
		m.onRenewed(domain, cert)
	}
	m.mu.Unlock()

	return nil
}

// renewCertificate performs the full ACME flow to renew a certificate.
func (m *RenewalManager) renewCertificate(domain string, client *Client, storage *Storage) (*Certificate, error) {
	// Load or create account key
	var accountKey *ecdsa.PrivateKey
	if storage.KeyExists() {
		var err error
		accountKey, err = storage.LoadAccountKey()
		if err != nil {
			return nil, fmt.Errorf("load account key: %w", err)
		}
	} else {
		key, err := GenerateAccountKey()
		if err != nil {
			return nil, fmt.Errorf("generate account key: %w", err)
		}
		accountKey = key
		if err := storage.SaveAccountKey(key); err != nil {
			return nil, fmt.Errorf("save account key: %w", err)
		}
	}

	// Register account if not already registered
	var account *Account
	if storage.AccountURIExists() {
		uri, err := storage.LoadAccountURI()
		if err != nil {
			return nil, fmt.Errorf("load account URI: %w", err)
		}
		contact, _ := storage.LoadAccountContact()
		account = &Account{
			URI:     uri,
			Key:     accountKey,
			Contact: contact,
		}
	} else {
		contact, _ := storage.LoadAccountContact()
		if len(contact) == 0 {
			contact = []string{"mailto:admin@example.com"}
		}
		var err error
		account, err = client.RegisterAccount(accountKey, contact, true)
		if err != nil {
			return nil, fmt.Errorf("register account: %w", err)
		}
		if err := storage.SaveAccountMetadata(account.URI, account.Contact); err != nil {
			return nil, fmt.Errorf("save account metadata: %w", err)
		}
	}

	// Create order
	order, err := client.NewOrder(account, []string{domain})
	if err != nil {
		return nil, fmt.Errorf("create order: %w", err)
	}

	// Get authorization and complete HTTP-01 challenge
	for _, authzURL := range order.Authorizations {
		authz, err := client.GetAuthorization(account, authzURL.URL)
		if err != nil {
			return nil, fmt.Errorf("get authorization: %w", err)
		}

		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				if err := client.AnswerChallenge(account, ch.URL, ch.Token); err != nil {
					return nil, fmt.Errorf("answer challenge: %w", err)
				}
			}
		}
	}

	// Generate CSR
	csrDER, err := generateCSR(domain, accountKey)
	if err != nil {
		return nil, fmt.Errorf("generate CSR: %w", err)
	}

	// Finalize order
	finalized, err := client.FinalizeOrder(account, order, csrDER)
	if err != nil {
		return nil, fmt.Errorf("finalize order: %w", err)
	}

	// Download certificate
	certPEM, err := client.DownloadCertificate(account, finalized.Certificate)
	if err != nil {
		return nil, fmt.Errorf("download certificate: %w", err)
	}

	// Parse certificate to get NotAfter
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	chainPEM := string(certPEM)

	certObj := &Certificate{
		Domain:   domain,
		CertPEM:  string(certPEM),
		ChainPEM: chainPEM,
		NotAfter: cert.NotAfter,
		IssuedAt: cert.NotBefore,
		OrderURI: finalized.URI,
	}

	// Save to disk
	if err := storage.SaveCertificate(certObj); err != nil {
		return nil, fmt.Errorf("save certificate: %w", err)
	}

	return certObj, nil
}

// generateCSR generates a PKCS#10 CSR for a domain using the account key.
func generateCSR(domain string, key *ecdsa.PrivateKey) ([]byte, error) {
	template := &x509.CertificateRequest{
		Subject:   pkix.Name{CommonName: domain},
		DNSNames:  []string{domain},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	return csrDER, nil
}
