package webfilter

import (
	"testing"
)

func TestWebFilterMatch(t *testing.T) {
	r := &Rule{ID: "1", Domain: "*.evil.com", Action: ActionBlock, Category: CategoryMalware, Enabled: true}
	if !r.Match("evil.com") || !r.Match("www.evil.com") || r.Match("notevil.com") {
		t.Fatal("wildcard match failed")
	}
}

func TestFilterEvaluate(t *testing.T) {
	f := NewFilter(Config{Enabled: true})
	f.AddRule(&Rule{ID: "1", Domain: "*.evil.com", Action: ActionBlock, Category: CategoryMalware, Enabled: true})

	action, rule := f.Evaluate("www.evil.com")
	if action != ActionBlock || rule == nil || rule.ID != "1" {
		t.Fatalf("expected block, got %v %+v", action, rule)
	}

	action, rule = f.Evaluate("evil.com")
	if action != ActionBlock || rule == nil || rule.ID != "1" {
		t.Fatalf("expected block for exact match, got %v %+v", action, rule)
	}

	action, rule = f.Evaluate("good.com")
	if action != ActionAllow || rule != nil {
		t.Fatalf("expected allow, got %v %+v", action, rule)
	}
}

func TestFilterBypass(t *testing.T) {
	f := NewFilter(Config{Enabled: true, BypassList: []string{"trusted.com"}})
	f.AddRule(&Rule{ID: "1", Domain: "trusted.com", Action: ActionBlock, Category: CategoryMalware, Enabled: true})

	action, _ := f.Evaluate("www.trusted.com")
	if action != ActionAllow {
		t.Fatalf("expected allow due to bypass, got %v", action)
	}
}

func TestFilterDisabled(t *testing.T) {
	f := NewFilter(Config{Enabled: false})
	f.AddRule(&Rule{ID: "1", Domain: "evil.com", Action: ActionBlock, Category: CategoryMalware, Enabled: true})

	action, _ := f.Evaluate("evil.com")
	if action != ActionAllow {
		t.Fatalf("expected allow when disabled, got %v", action)
	}
}

func TestFilterAddRemoveRule(t *testing.T) {
	f := NewFilter(Config{Enabled: true})
	f.AddRule(&Rule{ID: "1", Domain: "a.com", Action: ActionBlock, Category: CategoryMalware, Enabled: true})
	if f.Count() != 1 {
		t.Fatal("expected 1 rule")
	}
	f.RemoveRule("1")
	if f.Count() != 0 {
		t.Fatal("expected 0 rules after removal")
	}
}
