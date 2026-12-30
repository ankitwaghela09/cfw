package dlp

import (
	"testing"
)

func TestDLPConfig(t *testing.T) {
	f := NewInspector(Config{Enabled: true, BlockOnDetect: true})
	cfg := f.Config()
	if !cfg.Enabled || !cfg.BlockOnDetect {
		t.Fatal("config not applied correctly")
	}
}

func TestDLPAddRemoveRule(t *testing.T) {
	i := NewInspector(Config{Enabled: true})

	r := &Rule{
		ID:       "rule-1",
		Name:     "Credit Card",
		Category: CategoryCreditCard,
		Pattern:  `\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}`,
		Action:   ActionBlock,
		Enabled:  true,
	}
	if err := i.AddRule(r); err != nil {
		t.Fatalf("add rule: %v", err)
	}

	if err := i.AddRule(r); err == nil {
		t.Fatal("expected error adding duplicate rule")
	}

	if i.CountRules() != 1 {
		t.Fatalf("expected 1 rule, got %d", i.CountRules())
	}

	if err := i.RemoveRule("rule-1"); err != nil {
		t.Fatalf("remove rule: %v", err)
	}
	if i.CountRules() != 0 {
		t.Fatal("expected 0 rules after removal")
	}
}

func TestInspectorEvaluate(t *testing.T) {
	i := NewInspector(Config{Enabled: true})
	i.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Credit Card",
		Category: CategoryCreditCard,
		Pattern:  `\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}`,
		Action:   ActionBlock,
		Enabled:  true,
	})

	action, rule, matched := i.Evaluate([]byte("Card number: 4111-2222-3333-4444"))
	if action != ActionBlock || rule == nil || rule.ID != "rule-1" || !matched {
		t.Fatalf("expected block rule-1, got action=%s rule=%+v matched=%v", action, rule, matched)
	}

	action, rule, matched = i.Evaluate([]byte("This is safe data"))
	if action != ActionAllow || rule != nil || matched {
		t.Fatalf("expected allow no match, got action=%s rule=%+v matched=%v", action, rule, matched)
	}
}

func TestInspectorDisabled(t *testing.T) {
	i := NewInspector(Config{Enabled: false})
	i.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Test",
		Category: CategoryCreditCard,
		Pattern:  `\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}`,
		Action:   ActionBlock,
		Enabled:  true,
	})

	action, _, matched := i.Evaluate([]byte("1234-5678-9012-3456"))
	if action != ActionAllow || matched {
		t.Fatalf("expected allow when disabled, got action=%s matched=%v", action, matched)
	}
}

func TestInspectorEnableDisableRule(t *testing.T) {
	i := NewInspector(Config{Enabled: true})
	i.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Test",
		Category: CategoryCreditCard,
		Pattern:  `\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}`,
		Action:   ActionBlock,
		Enabled:  true,
	})

	action, _, matched := i.Evaluate([]byte("1234-5678-9012-3456"))
	if !matched || action != ActionBlock {
		t.Fatal("expected block match")
	}

	i.EnableRule("rule-1", false)

	action, _, matched = i.Evaluate([]byte("1234-5678-9012-3456"))
	if matched || action != ActionAllow {
		t.Fatalf("expected allow after disabling rule, got action=%s matched=%v", action, matched)
	}
}
