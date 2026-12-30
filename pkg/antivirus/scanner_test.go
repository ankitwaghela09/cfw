package antivirus

import (
	"testing"
)

func TestAntivirusScanner(t *testing.T) {
	s := NewScanner(Config{Enabled: true})

	// Test with clean content
	result, err := s.ScanData([]byte("clean content"), "test.txt")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if result.Infected {
		t.Fatalf("expected clean, got infected: %s", result.VirusName)
	}

	// Add a signature
	sig := &Signature{
		ID:       "test-virus-1",
		Name:     "Test.Virus",
		Type:     "trojan",
		MD5:      hashData([]byte("EVIL_VIRUS_CONTENT")),
		Enabled:  true,
	}
	if err := s.AddSignature(sig); err != nil {
		t.Fatalf("add signature: %v", err)
	}

	// Test infected content
	result, err = s.ScanData([]byte("EVIL_VIRUS_CONTENT"), "test.txt")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !result.Infected {
		t.Fatal("expected infected file")
	}
	if result.VirusName != "Test.Virus" {
		t.Fatalf("expected Test.Virus, got %s", result.VirusName)
	}
}

func TestScannerDisabled(t *testing.T) {
	s := NewScanner(Config{Enabled: false})
	s.AddSignature(&Signature{
		ID:   "test-virus",
		Name: "Test.Virus",
		Type: "trojan",
		MD5:  hashData([]byte("EVIL")),
	})

	result, err := s.ScanData([]byte("EVIL"), "test.txt")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if result.Infected {
		t.Fatal("expected not infected when disabled")
	}
}

func TestScannerAddRemoveRule(t *testing.T) {
	s := NewScanner(Config{Enabled: true})

	sig := &Signature{
		ID:       "test-1",
		Name:     "Test.Virus",
		Type:     "trojan",
		MD5:      hashData([]byte("virus1")),
		Enabled:  true,
	}
	if err := s.AddSignature(sig); err != nil {
		t.Fatalf("add signature: %v", err)
	}
	if s.CountRules() != 1 {
		t.Fatalf("expected 1 rule, got %d", s.CountRules())
	}

	if err := s.RemoveSignature("test-1"); err != nil {
		t.Fatalf("remove signature: %v", err)
	}
	if s.CountRules() != 0 {
		t.Fatal("expected 0 rules after removal")
	}
}
