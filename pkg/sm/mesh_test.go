package sm

import (
	"testing"
	"time"
)

func TestSMConfig(t *testing.T) {
	c := Config{
		Enabled:            true,
		Mode:               ModeSidecar,
		PKIProvider:        "vault",
		CertRotateInterval: 86400,
	}
	m := NewManager(c)
	cfg := m.Config()
	if !cfg.Enabled || cfg.Mode != ModeSidecar || cfg.PKIProvider != "vault" || cfg.CertRotateInterval != 86400 {
		t.Fatal("config not applied correctly")
	}
}

func TestSMAddRemoveService(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	m.AddService(&Service{ID: "s1", Name: "svc1", Namespace: "default", Endpoints: []string{"10.0.0.1:8080"}, Enabled: true})
	if len(m.Services()) != 1 {
		t.Fatal("expected 1 service")
	}

	m.RemoveService("s1")
	if len(m.Services()) != 0 {
		t.Fatal("expected 0 services after removal")
	}
}

func TestSMCert(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	now := time.Now()
	cert := &ServiceCert{
		ServiceID: "svc1",
		CertPEM:   "-----BEGIN CERTIFICATE-----...",
		KeyPEM:    "-----BEGIN PRIVATE KEY-----...",
		NotAfter:  now.Add(24 * time.Hour),
	}
	m.SetCert(cert)

	c, ok := m.GetCert("svc1")
	if !ok || c.ServiceID != "svc1" {
		t.Fatal("expected to get cert for svc1")
	}

	if m.CertNeedsRotation("svc1") {
		t.Fatal("expected cert not to need rotation yet")
	}

	// Set cert to expire soon
	cert.NotAfter = now.Add(1 * time.Hour)
	m.SetCert(cert)
	if !m.CertNeedsRotation("svc1") {
		t.Fatal("expected cert to need rotation (expires in 1 hour)")
	}
}
