package antispam

import (
	"testing"
)

func TestFilterConfig(t *testing.T) {
	f := NewFilter(Config{
		Enabled:           true,
		RBLEnabled:        true,
		RBLDomains:        []string{"zen.spamhaus.org"},
		BayesianEnabled:   true,
		BayesianThreshold: 0.5,
	})
	if !f.Config().Enabled || !f.Config().RBLEnabled {
		t.Fatal("config not applied correctly")
	}
}

func TestFilterEvaluate(t *testing.T) {
	f := NewFilter(Config{Enabled: true})
	f.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "VIAGRA",
		Pattern:  "VIAGRA",
		Action:   ActionBlock,
		Enabled:  true,
	})

	// Clean message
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
		t.Fatal("expected not spam")
	}

	// Spam message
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
		t.Fatalf("expected 1 rule, got %d", f.CountRules())
	}
	if err := f.RemoveRule("rule-1"); err != nil {
		t.Fatalf("remove rule: %v", err)
	}
	if f.CountRules() != 0 {
		t.Fatal("expected 0 rules after removal")
	}
}
