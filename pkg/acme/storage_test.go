package acme

import (
	"os"
	"testing"
	"time"
)

func TestStorageSaveLoadAccountKey(t *testing.T) {
	dir := t.TempDir()
	storage := NewStorage(dir)

	key, err := GenerateAccountKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	if err := storage.SaveAccountKey(key); err != nil {
		t.Fatalf("save key: %v", err)
	}

	loaded, err := storage.LoadAccountKey()
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	if loaded == nil {
		t.Fatal("expected non-nil loaded key")
	}
	if loaded.Curve != key.Curve {
		t.Fatal("expected same curve")
	}

	// KeyExists should return true
	if !storage.KeyExists() {
		t.Fatal("expected key to exist")
	}
}

func TestStorageSaveLoadCertMetadata(t *testing.T) {
	dir := t.TempDir()
	storage := NewStorage(dir)

	notAfter := time.Now().Add(90 * 24 * time.Hour)
	issuedAt := time.Now()

	meta := CertMeta{
		Domain:   "example.com",
		NotAfter: notAfter,
		IssuedAt: issuedAt,
		RenewAt:  notAfter.Add(-30 * 24 * time.Hour),
		OrderURI: "https://example.com/acme/order/1",
	}

	if err := storage.saveMeta("example.com", meta); err != nil {
		t.Fatalf("save meta: %v", err)
	}

	loaded, err := storage.LoadMeta("example.com")
	if err != nil {
		t.Fatalf("load meta: %v", err)
	}
	if loaded.Domain != "example.com" {
		t.Fatalf("expected domain example.com, got %s", loaded.Domain)
	}
	if loaded.OrderURI != "https://example.com/acme/order/1" {
		t.Fatalf("expected order URI, got %s", loaded.OrderURI)
	}
}

func TestStorageNeedsRenewal(t *testing.T) {
	dir := t.TempDir()
	storage := NewStorage(dir)

	// Certificate that expires soon (needs renewal)
	notAfterSoon := time.Now().Add(10 * 24 * time.Hour)
	metaSoon := CertMeta{
		Domain:   "soon.example.com",
		NotAfter: notAfterSoon,
		IssuedAt: time.Now().Add(-60 * 24 * time.Hour),
		RenewAt:  notAfterSoon.Add(-30 * 24 * time.Hour), // 20 days ago - should renew
		OrderURI: "https://example.com/acme/order/1",
	}
	if err := storage.saveMeta("soon.example.com", metaSoon); err != nil {
		t.Fatalf("save meta: %v", err)
	}

	needsRenew, remaining, err := storage.NeedsRenewal("soon.example.com")
	if err != nil {
		t.Fatalf("needs renewal: %v", err)
	}
	if !needsRenew {
		t.Fatal("expected needs renewal for soon-expiring cert")
	}
	if remaining <= 0 {
		t.Fatalf("expected positive remaining time, got %v", remaining)
	}

	// Certificate that doesn't expire soon (no renewal needed)
	notAfterLater := time.Now().Add(120 * 24 * time.Hour)
	metaLater := CertMeta{
		Domain:   "later.example.com",
		NotAfter: notAfterLater,
		IssuedAt: time.Now(),
		RenewAt:  notAfterLater.Add(-30 * 24 * time.Hour), // 90 days from now - no renewal
		OrderURI: "https://example.com/acme/order/2",
	}
	if err := storage.saveMeta("later.example.com", metaLater); err != nil {
		t.Fatalf("save meta: %v", err)
	}

	needsRenew2, _, err := storage.NeedsRenewal("later.example.com")
	if err != nil {
		t.Fatalf("needs renewal: %v", err)
	}
	if needsRenew2 {
		t.Fatal("expected no renewal for long-lived cert")
	}
}

func TestStorageListCerts(t *testing.T) {
	dir := t.TempDir()
	storage := NewStorage(dir)

	// No certs initially
	domains, err := storage.ListCerts()
	if err != nil {
		t.Fatalf("list certs: %v", err)
	}
	if len(domains) != 0 {
		t.Fatalf("expected 0 certs, got %d", len(domains))
	}

	// Save metadata for two domains
	for _, d := range []string{"example.com", "test.com"} {
		meta := CertMeta{
			Domain:   d,
			NotAfter: time.Now().Add(90 * 24 * time.Hour),
			IssuedAt: time.Now(),
			RenewAt:  time.Now().Add(60 * 24 * time.Hour),
		}
		if err := storage.saveMeta(d, meta); err != nil {
			t.Fatalf("save meta for %s: %v", d, err)
		}
	}

	domains, err = storage.ListCerts()
	if err != nil {
		t.Fatalf("list certs: %v", err)
	}
	if len(domains) != 2 {
		t.Fatalf("expected 2 certs, got %d: %v", len(domains), domains)
	}
}

func TestStorageCertExists(t *testing.T) {
	dir := t.TempDir()
	storage := NewStorage(dir)

	if storage.CertExists("nonexistent.com") {
		t.Fatal("expected cert not to exist")
	}

	// Create the cert file
	certDir := storage.CertDir("example.com")
	if err := os.MkdirAll(certDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	certPath := storage.CertPath("example.com")
	if err := os.WriteFile(certPath, []byte("fake-cert"), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	if !storage.CertExists("example.com") {
		t.Fatal("expected cert to exist")
	}
}

func TestStorageAccountURI(t *testing.T) {
	dir := t.TempDir()
	storage := NewStorage(dir)

	if storage.AccountURIExists() {
		t.Fatal("expected no account URI initially")
	}

	if err := storage.SaveAccountMetadata("https://acme.example.com/account/1", []string{"mailto:admin@example.com"}); err != nil {
		t.Fatalf("save account metadata: %v", err)
	}

	if !storage.AccountURIExists() {
		t.Fatal("expected account URI to exist")
	}

	uri, err := storage.LoadAccountURI()
	if err != nil {
		t.Fatalf("load account URI: %v", err)
	}
	if uri != "https://acme.example.com/account/1" {
		t.Fatalf("expected URI, got %s", uri)
	}

	contact, err := storage.LoadAccountContact()
	if err != nil {
		t.Fatalf("load contact: %v", err)
	}
	if len(contact) != 1 || contact[0] != "mailto:admin@example.com" {
		t.Fatalf("expected contact email, got %v", contact)
	}
}
