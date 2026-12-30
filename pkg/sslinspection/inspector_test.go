package sslinspection

import (
	"testing"
)

func TestInspectorModes(t *testing.T) {
	for _, mode := range []Mode{ModeDisabled, ModeSNIOnly, ModeMITM} {
		i := NewInspector(Config{Enabled: true, Mode: mode})
		if i.Mode() != mode {
			t.Fatalf("expected mode %v, got %v", mode, i.Mode())
		}
	}
}

func TestInspectorExemptDomain(t *testing.T) {
	i := NewInspector(Config{Enabled: true, Mode: ModeMITM, ExemptDomains: []string{"bank.com"}})
	if !i.IsExempt("bank.com") {
		t.Fatal("expected bank.com to be exempt")
	}
	if i.IsExempt("evil.com") {
		t.Fatal("expected evil.com to not be exempt")
	}
}

func TestGenerateCACert(t *testing.T) {
	key, cert, err := GenerateCACert("cfw-ca")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	if key == nil || cert == nil {
		t.Fatal("expected non-nil key and cert")
	}
	if cert.Subject.CommonName != "cfw-ca" {
		t.Fatalf("expected CN=cfw-ca, got %s", cert.Subject.CommonName)
	}
	if !cert.IsCA {
		t.Fatal("expected IsCA=true")
	}
}

func TestInspectorConfig(t *testing.T) {
	i := NewInspector(Config{Enabled: true, Mode: ModeMITM, TLS12: true, TLS13: true})
	cfg := i.Config()
	if !cfg.Enabled || cfg.Mode != ModeMITM || !cfg.TLS12 || !cfg.TLS13 {
		t.Fatal("config not applied correctly")
	}
}

func TestInspectorUpdateConfig(t *testing.T) {
	i := NewInspector(Config{Enabled: true, Mode: ModeDisabled})
	i.UpdateConfig(Config{Enabled: true, Mode: ModeMITM})
	if i.Mode() != ModeMITM {
		t.Fatal("expected MITM mode after update")
	}
}
