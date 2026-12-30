package compliance

import (
	"testing"
	"time"
)

func TestComplianceConfig(t *testing.T) {
	c := Config{
		Enabled:           true,
		Frameworks:        []Framework{FrameworkPCI_DSS, FrameworkHIPAA, FrameworkGDPR},
		RemediationAuto:   true,
		ExportTarget:      "s3",
		RetentionDays:     365,
	}
	m := NewManager(c)
	cfg := m.Config()
	if !cfg.Enabled || len(cfg.Frameworks) != 3 || !cfg.RemediationAuto {
		t.Fatal("config not applied correctly")
	}
}

func TestComplianceControl(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	c := &Control{
		ID:          "PCI-1.1",
		Framework:   FrameworkPCI_DSS,
		Title:       "Install firewalls",
		Description: "Install firewalls to protect cardholder data",
		Status:      ControlStatusCompliant,
		LastChecked: time.Now(),
	}
	m.AddControl(c)

	got, ok := m.GetControl("PCI-1.1")
	if !ok || got.Status != ControlStatusCompliant {
		t.Fatal("expected compliant control")
	}

	if len(m.Controls()) != 1 {
		t.Fatal("expected 1 control")
	}
}

func TestComplianceUpdateStatus(t *testing.T) {
	m := NewManager(Config{Enabled: true})
	m.AddControl(&Control{ID: "HIPAA-1", Framework: FrameworkHIPAA, Title: "Access Control", Status: ControlStatusCompliant})

	m.UpdateControlStatus("HIPAA-1", ControlStatusNonCompliant)
	c, ok := m.GetControl("HIPAA-1")
	if !ok || c.Status != ControlStatusNonCompliant {
		t.Fatal("expected non_compliant status")
	}
}

func TestComplianceGenerateReport(t *testing.T) {
	m := NewManager(Config{Enabled: true, Frameworks: []Framework{FrameworkPCI_DSS}})
	m.AddControl(&Control{ID: "PCI-1", Framework: FrameworkPCI_DSS, Title: "Firewall", Status: ControlStatusCompliant})
	m.AddControl(&Control{ID: "PCI-2", Framework: FrameworkPCI_DSS, Title: "Encryption", Status: ControlStatusNonCompliant})

	report := m.GenerateReport(FrameworkPCI_DSS, "report-1")
	if len(report.Controls) != 2 || report.Compliant {
		t.Fatal("expected 2 controls, non-compliant report")
	}

	m.AddReport(report)
	if len(m.Reports()) != 1 {
		t.Fatal("expected 1 report")
	}
}
