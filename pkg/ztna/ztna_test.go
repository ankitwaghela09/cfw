package ztna

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestZTNAConfig(t *testing.T) {
	c := Config{
		Enabled:     true,
		Mode:        ModeBoth,
		OIDCIssuerURL: "https://accounts.google.com",
		OIDCClientID:  "client-id",
		MTLSEnabled:   true,
		TokenTTL:      900,
		RefreshTTL:    86400,
		DeviceBinding: true,
	}
	m := NewManager(c)
	cfg := m.Config()
	if !cfg.Enabled || cfg.Mode != ModeBoth || !cfg.DeviceBinding {
		t.Fatal("config not applied correctly")
	}
}

func TestZTNADeviceRegister(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	d, err := m.RegisterDevice("dev-1", "Laptop", "abc123", "hw-456")
	if err != nil {
		t.Fatalf("register device: %v", err)
	}
	if d.ID != "dev-1" || d.Approved {
		t.Fatal("expected unapproved device")
	}

	if err := m.ApproveDevice("dev-1"); err != nil {
		t.Fatalf("approve device: %v", err)
	}
	d, ok := m.GetDevice("dev-1")
	if !ok || !d.Approved {
		t.Fatal("expected approved device")
	}

	if _, ok := m.GetDevice("nonexistent"); ok {
		t.Fatal("expected not found for nonexistent device")
	}
}

func TestZTNASession(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	s, err := m.CreateSession("user-1", "dev-1", "access-token-1", "refresh-token-1", 900*time.Second)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if s.UserID != "user-1" || s.DeviceID != "dev-1" {
		t.Fatal("expected session with user/device")
	}

	s2, ok := m.GetSession("access-token-1")
	if !ok || s2.ID != s.ID {
		t.Fatal("expected to find session by access token")
	}

	if err := m.RevokeSession("access-token-1"); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if _, ok := m.GetSession("access-token-1"); ok {
		t.Fatal("expected session revoked")
	}

	if err := m.RevokeSession("nonexistent"); err == nil {
		t.Fatal("expected error revoking nonexistent session")
	}
}

func TestZTNASessionsList(t *testing.T) {
	m := NewManager(Config{Enabled: true})
	m.CreateSession("user-1", "dev-1", "tok-1", "ref-1", 900*time.Second)
	m.CreateSession("user-2", "dev-2", "tok-2", "ref-2", 900*time.Second)

	sessions := m.Sessions()
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessions))
	}

	devices := m.Devices()
	if len(devices) != 0 {
		t.Fatalf("expected 0 devices, got %d", len(devices))
	}
}

func TestZTNAMTLSConfig(t *testing.T) {
	m := NewManager(Config{Enabled: true, MTLSEnabled: true})
	cfg := m.MTLSClientConfig()
	if cfg == nil {
		t.Fatal("expected TLS config when mTLS enabled")
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("expected RequireAndVerifyClientCert")
	}
}
