package vuln

import (
	"testing"
)

func TestScannerConfig(t *testing.T) {
	s := NewScanner(Config{Enabled: true})
	if !s.Config().Enabled {
		t.Fatal("expected enabled=true")
	}
}

func TestAddRemoveVulnerability(t *testing.T) {
	s := NewScanner(Config{Enabled: true})

	v := &Vulnerability{
		ID:       "CVE-2024-0001",
		Title:    "Test Vuln",
		Severity: SeverityHigh,
		CvssScore: 7.5,
	}
	if err := s.AddVulnerability(v); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := s.AddVulnerability(v); err == nil {
		t.Fatal("expected duplicate error")
	}

	if _, ok := s.GetVulnerability("CVE-2024-0001"); !ok {
		t.Fatal("expected vuln present")
	}
	if err := s.RemoveVulnerability("CVE-2024-0001"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := s.GetVulnerability("CVE-2024-0001"); ok {
		t.Fatal("expected removed")
	}
}

func TestScannerAddRemoveAsset(t *testing.T) {
	s := NewScanner(Config{Enabled: true})

	a := &Asset{
		ID:      "asset-1",
		IP:      "10.0.0.1",
		Hostname: "host-1",
	}
	if err := s.AddAsset(a); err != nil {
		t.Fatalf("add asset: %v", err)
	}
	if err := s.AddAsset(a); err == nil {
		t.Fatal("expected duplicate error")
	}
	if _, ok := s.GetAsset("asset-1"); !ok {
		t.Fatal("expected asset present")
	}
	if err := s.RemoveAsset("asset-1"); err != nil {
		t.Fatalf("remove asset: %v", err)
	}
	if _, ok := s.GetAsset("asset-1"); ok {
		t.Fatal("expected asset removed")
	}
}

func TestScannerCounts(t *testing.T) {
	s := NewScanner(Config{Enabled: true})
	s.AddVulnerability(&Vulnerability{ID: "CVE-1", Severity: SeverityCritical})
	s.AddVulnerability(&Vulnerability{ID: "CVE-2024-0002", Severity: SeverityHigh})

	if s.CountVulns() != 2 {
		t.Fatalf("expected 2 vulns, got %d", s.CountVulns())
	}
	counts := s.SeverityCount()
	if counts[SeverityCritical] != 1 || counts[SeverityHigh] != 1 {
		t.Fatalf("expected 1 critical, 1 high; got %+v", counts)
	}
}
