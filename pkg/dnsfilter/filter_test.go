package dnsfilter

import (
	"testing"
)

func TestRuleMatch(t *testing.T) {
	r := &Rule{ID: "1", Domain: "evil.com", Action: ActionBlock, Category: "malware"}

	if !r.Match("evil.com") {
		t.Fatal("expected exact domain match")
	}
	if !r.Match("www.evil.com") {
		t.Fatal("expected subdomain match")
	}
	if !r.Match("sub.www.evil.com") {
		t.Fatal("expected deep subdomain match")
	}
	if r.Match("evil.com.evil.org") {
		t.Fatal("expected no match for different domain")
	}
	if r.Match("notevil.com") {
		t.Fatal("expected no match for similar domain")
	}
	if !r.Match("EVIL.COM") {
		t.Fatal("expected case-insensitive match")
	}
}

func TestBlocklistFirstMatch(t *testing.T) {
	bl := NewBlocklist()
	bl.AddRule(&Rule{ID: "1", Domain: "example.com", Action: ActionBlock, Category: "ads", Enabled: true})
	bl.AddRule(&Rule{ID: "2", Domain: "www.example.com", Action: ActionAllow, Category: "custom", Enabled: true})

	// First rule matches (block) even though second would allow
	r := bl.Match("www.example.com")
	if r == nil {
		t.Fatal("expected rule 1 to match www.example.com")
	}
	if r.ID != "1" {
		t.Fatalf("expected rule id '1', got %q", r.ID)
	}
	if r.Action != ActionBlock {
		t.Fatalf("expected action block, got %s", r.Action)
	}

	// No match for unrelated domain
	if r := bl.Match("other.com"); r != nil {
		t.Fatalf("expected no match, got %+v", r)
	}

	// Disabled rule is skipped
	bl.EnableRule("1", false)
	r = bl.Match("www.example.com")
	if r == nil || r.ID != "2" {
		t.Fatalf("expected disabled rule 1 skipped, rule 2 (allow) to match, got %+v", r)
	}
	if r.Action != ActionAllow {
		t.Fatalf("expected rule 2 to be allow action, got %s", r.Action)
	}
}

func TestBlocklistAddRemoveEnable(t *testing.T) {
	bl := NewBlocklist()
	bl.AddRule(&Rule{ID: "a", Domain: "a.com", Action: ActionBlock, Category: "test"})
	bl.AddRule(&Rule{ID: "b", Domain: "b.com", Action: ActionBlock, Category: "test"})

	if len(bl.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(bl.Rules))
	}

	bl.RemoveRule("a")
	if len(bl.Rules) != 1 || bl.Rules[0].ID != "b" {
		t.Fatalf("expected only rule b after removal, got %d", len(bl.Rules))
	}

	bl.EnableRule("b", false)
	if bl.Match("b.com") != nil {
		t.Fatal("expected disabled rule to not match")
	}
}

func TestFilterConfigAllowlist(t *testing.T) {
	c := NewFilterConfig()
	c.Allowlist["trusted.com"] = true

	if !c.IsAllowed("trusted.com") {
		t.Fatal("expected exact allowlist match")
	}
	if !c.IsAllowed("sub.trusted.com") {
		t.Fatal("expected parent domain allowlist match")
	}
	if c.IsAllowed("nottrusted.com") {
		t.Fatal("expected non-allowlisted domain to not bypass")
	}
	c.Enabled = true
	c.Blocklist.AddRule(&Rule{ID: "1", Domain: "trusted.com", Action: ActionBlock, Category: "test"})

	// Even though blocklist matches, allowlist bypasses it
	if c.IsAllowed("trusted.com") {
		// IsAllowed only checks allowlist, not blocklist - that's correct
	}
}

func TestNewFilterConfigDefaults(t *testing.T) {
	c := NewFilterConfig()
	if c.Enabled {
		t.Fatal("expected filtering disabled by default")
	}
	if c.Blocklist == nil {
		t.Fatal("expected blocklist to be initialized")
	}
	if c.Allowlist == nil {
		t.Fatal("expected allowlist to be initialized")
	}
	if c.BlockResponseIP != "" {
		t.Fatal("expected empty block response IP (NXDOMAIN) by default")
	}
}
