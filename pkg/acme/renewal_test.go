package acme

import (
	"testing"
	"time"
)

func TestDefaultRenewalConfig(t *testing.T) {
	config := DefaultRenewalConfig()
	if config.RenewBefore != 30*24*time.Hour {
		t.Fatalf("expected 30 days renew before, got %v", config.RenewBefore)
	}
	if config.CheckInterval != 24*time.Hour {
		t.Fatalf("expected 24 hours check interval, got %v", config.CheckInterval)
	}
}

func TestNewRenewalManager(t *testing.T) {
	client := &Client{}
	storage := NewStorage(t.TempDir())
	config := DefaultRenewalConfig()

	m := NewRenewalManager(client, storage, config)
	if m == nil {
		t.Fatal("expected non-nil manager")
	}
	if m.Running() {
		t.Fatal("expected not running initially")
	}
	if m.interval != config.CheckInterval {
		t.Fatalf("expected interval %v, got %v", config.CheckInterval, m.interval)
	}
	if m.renewBefore != config.RenewBefore {
		t.Fatalf("expected renewBefore %v, got %v", config.RenewBefore, m.renewBefore)
	}
}

func TestRenewalManagerSetRenewedCallback(t *testing.T) {
	m := NewRenewalManager(&Client{}, NewStorage(t.TempDir()), DefaultRenewalConfig())

	called := false
	m.SetRenewedCallback(func(domain string, cert *Certificate) {
		called = true
		if domain != "example.com" {
			t.Fatalf("expected domain example.com, got %s", domain)
		}
		if cert == nil {
			t.Fatal("expected non-nil cert")
		}
	})

	m.mu.Lock()
	if m.onRenewed == nil {
		t.Fatal("expected callback to be set")
	}
	m.mu.Unlock()

	_ = called
}

func TestRenewalManagerRunning(t *testing.T) {
	m := NewRenewalManager(&Client{}, NewStorage(t.TempDir()), DefaultRenewalConfig())
	if m.Running() {
		t.Fatal("expected not running initially")
	}
}

func TestRenewalManagerCheckAllNoCerts(t *testing.T) {
	m := NewRenewalManager(&Client{}, NewStorage(t.TempDir()), DefaultRenewalConfig())

	// Should not error when there are no certificates
	m.checkAll()
}

func TestRenewalManagerCheckAndRenewNotRunning(t *testing.T) {
	m := NewRenewalManager(&Client{}, NewStorage(t.TempDir()), DefaultRenewalConfig())

	// Save a cert that needs renewal
	meta := CertMeta{
		Domain:   "example.com",
		NotAfter: time.Now().Add(10 * 24 * time.Hour),
		IssuedAt: time.Now().Add(-60 * 24 * time.Hour),
		RenewAt:  time.Now().Add(-20 * 24 * time.Hour),
	}
	if err := m.storage.saveMeta("example.com", meta); err != nil {
		t.Fatalf("save meta: %v", err)
	}

	// Should not panic when not running (manager is stopped)
	m.checkAndRenew("example.com")
}
