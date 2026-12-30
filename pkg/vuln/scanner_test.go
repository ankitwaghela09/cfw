package vuln

import (
	"testing"
)

func TestScannerConfig(t *testing.T) {
	c := Config{
		Enabled:         true,
		ScanInterval:    3600,
		CVEFeedURL:      "https://cve.mitre.org/data/downloads/allitems.csv",
		ScanSubnets:     []string{"10.0.0.0/24", "192.168.0.0/16"},
		MaxConcurrent:   10,
	}
	s := NewScanner(c)

	cfg := s.Config()
	if !cfg.Enabled || cfg.ScanInterval != 3600 || cfg.MaxConcurrent != 10 {
		t.Fatal("config not applied correctly")
	}
}

func TestScannerAddRemoveVuln(t *testing.T) {
	s := NewScanner(Config{Enabled: true})

	v := &Vulnerability{
		ID:          "CVE-2024-0001",
		Title:       "Test Vulnerability",
		Description: "Test vulnerability description",
		Severity:    SeverityHigh,
		CvssScore:   7.5,
	}
	if err := s.AddVulnerability(v); err != nil {
		t.Fatalf("add vuln: %v", err)
	}

	if err := s.AddVulnerability(v); err == nil {
		t.Fatal("expected error adding duplicate vuln")
	}

	v2, ok := s.GetVulnerability("CVE-2024-0001")
	if !ok || v2.ID != "CVE-2024-0001" {
		t.Fatal("expected vuln CVE-2024-0001")
	}

	if err := s.RemoveVulnerability("CVE-2024-0001"); err != nil {
		t.Fatalf("remove vuln: %v", err)
	}
	if _, ok := s.GetVulnerability("CVE-2024-0001"); ok {
		t.Fatal("expected vuln removed")
	}
}

func TestScannerCounts(t *testing.T) {
	s := NewScanner(Config{Enabled: true})

	v1 := &Vulnerability{
		ID:       "CVE-2024-0001",
		Title:     "Vuln 1",
		Severity:   SeverityHigh,
	}
	v2 := &Vulnerability{
		ID:       "CVE-2024-0002",
		Title:     "Vuln 2",
		Severity:   SeverityCritical,
	}
	s.AddVulnerability(v1)
	s.AddVulnerability(v2)

	counts := s.SeverityCount()
	if counts[SeverityHigh] != 1 || counts[SeverityCritical] != 1 {
		t.Fatalf("expected 1 high, 1 critical, got %+v", counts)
	}

	if s.CountVulns() != 2 {
		t.Fatalf("expected 2 vulns, got %d", s.CountVulns())
	}
}

func TestScannerAddRemoveAsset(t *testing.T) {
	s := NewScanner(Config{Enabled: true})

	a := &Asset{
		ID:           "asset-1",
		IP:           "10.0.0.1",
		Hostname:     "server-01",
		MAC:          "00:11:22:33:44:55",
		OS:           "Windows 10",
		Ports:        []uint16{80, 443},
		Services:     []string{"http", "https"},
	}
	if err := s.AddAsset(a); err != nil {
		t.Fatalf("add asset: %v", err)
	}

	if err := s.AddAsset(a); err == nil {
		t.Fatal("expected error adding duplicate asset")
	}

	a2, ok := s.GetAsset("asset-1")
	if !ok || a2.ID != "asset-1" {
		t.Fatal("expected asset asset-1")
	}

	if err := s.RemoveAsset("asset-1"); err != nil {
		t.Fatalf("remove asset: %v", err)
	}
	if _, ok := s.GetAsset("asset-1"); ok {
		t.Fatal("expected asset removed")
	}
}