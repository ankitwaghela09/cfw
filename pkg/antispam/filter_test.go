package antispam

import (
	"testing"
)

func TestFilterConfig(t *testing.T) {
	c := Config{
		Enabled:           true,
		RBLEnabled:        true,
		RBLDomains:        []string{"zen.spamhaus.org"},
		BayesianEnabled:   true,
		BayesianThreshold: 0.5,
	}
	f := NewFilter(c)

	cfg := f.Config()
	if !cfg.Enabled || !cfg.RBLEnabled || cfg.RBLDomains[0] != "zen.spamhaus.org" {
		t.Fatal("config not applied correctly")
	}
}

func TestFilterEvaluate(t *testing.T) {
	f := NewFilter(Config{Enabled: true})
	f.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Viagra",
		Pattern:  "VIAGRA",
		Action:   ActionBlock,
		Enabled:  true,
	})

	// Test clean message
	result, err := f.Evaluate(&Message{
		From:     "alice@example.com",
		To:       []string{"bob@example.com"},
		Subject:  "Hello",
		Body:     "Hello Bob, how are you?",
	})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if result.Spam {
		t.Fatalf("expected not spam, got spam")
	}

	// Test spam message
	result, err = f.Evaluate(&Message{
		From:     "spammer@evil.com",
		To:       []string{"victim@example.com"},
		Subject:  "VIAGRA - Cheap Pills!",
		Body:     "Buy cheap VIAGRA online now! Limited time offer!",
	})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if !result.Spam {
		t.Fatal("expected spam detection")
	}
	if result.Action != ActionBlock {
		t.Fatalf("expected action block, got %s", result.Action)
	}
}

func TestFilterDisabled(t *testing.T) {
	f := NewFilter(Config{Enabled: false})
	f.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Test",
		Pattern:  "VIAGRA",
		Action:   ActionBlock,
		Enabled:  true,
	})

	result, err := f.Evaluate(&Message{
		From:     "spammer@example.com",
		To:       []string{"victim@example.com"},
		Subject:  "VIAGRA",
		Body:     "Buy cheap VIAGRA now!",
	})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if result.Spam {
		t.Fatal("expected not spam when disabled")
	}
}

func TestFilterAddRemoveRule(t *testing.T) {
	f := NewFilter(Config{Enabled: true})
	f.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Test",
		Pattern:  "VIAGRA",
		Action:   ActionBlock,
		Enabled:  true,
	})
	if f.CountRules() != 1 {
		t.Fatal("expected 1 rule")
	}
	if err := f.RemoveRule("rule-1"); err != nil {
		t.Fatalf("remove rule: %v", err)
	}
	if f.CountRules() != 0 {
		t.Fatal("expected 0 rules")
	}
}
