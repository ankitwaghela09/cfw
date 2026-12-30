package proxy

import (
	"testing"
)

func TestProxyWAFRule(t *testing.T) {
	p := NewProxy(Config{WAFEnabled: true})
	p.AddRule(&Rule{ID: "1", Name: "SQL Injection", Pattern: "SELECT", Action: "block", Severity: "critical", Enabled: true})

	blocked, matched := p.EvaluateRequest("GET", "/search?q=SELECT * FROM users", "")
	if !blocked || matched == nil || matched.ID != "1" {
		t.Fatal("expected block for SQL injection pattern")
	}
}

func TestProxyNoBlock(t *testing.T) {
	p := NewProxy(Config{WAFEnabled: true})
	p.AddRule(&Rule{ID: "1", Name: "SQL", Pattern: "SELECT", Action: "block", Severity: "high", Enabled: true})

	blocked, matched := p.EvaluateRequest("GET", "/search?q=hello", "")
	if blocked || matched != nil {
		t.Fatal("expected no block for clean request")
	}
}

func TestProxyWAFDisabled(t *testing.T) {
	p := NewProxy(Config{WAFEnabled: false})
	p.AddRule(&Rule{ID: "1", Name: "SQL", Pattern: "SELECT", Action: "block", Severity: "high", Enabled: true})

	blocked, _ := p.EvaluateRequest("GET", "/search?q=SELECT", "")
	if blocked {
		t.Fatal("expected no block when WAF disabled")
	}
}

func TestProxyAddRemoveRule(t *testing.T) {
	p := NewProxy(Config{WAFEnabled: true})
	p.AddRule(&Rule{ID: "1", Name: "test", Pattern: "test", Action: "block", Severity: "low", Enabled: true})
	if p.Count() != 1 {
		t.Fatal("expected 1 rule")
	}
	p.RemoveRule("1")
	if p.Count() != 0 {
		t.Fatal("expected 0 rules")
	}
}


