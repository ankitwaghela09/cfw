package dnsfilter

import (
	"testing"
)

func TestEngineDisabledAllowsAll(t *testing.T) {
	e := NewEngine(NewFilterConfig())
	// config.Enabled is false by default
	qr := e.Evaluate("evil.com", "10.0.0.5")
	if qr.Action != ActionAllow {
		t.Fatalf("expected allow when disabled, got %s", qr.Action)
	}
	if qr.Rule != nil {
		t.Fatal("expected no rule when disabled")
	}
}

func TestEngineBlockMatch(t *testing.T) {
	c := NewFilterConfig()
	c.Enabled = true
	c.Blocklist.AddRule(&Rule{ID: "1", Domain: "evil.com", Action: ActionBlock, Category: "malware", Enabled: true})

	e := NewEngine(c)
	qr := e.Evaluate("www.evil.com", "10.0.0.5")
	if qr.Action != ActionBlock {
		t.Fatalf("expected block, got %s", qr.Action)
	}
	if qr.Rule == nil || qr.Rule.ID != "1" {
		t.Fatalf("expected rule 1, got %+v", qr.Rule)
	}
	if qr.Category != "malware" {
		t.Fatalf("expected category malware, got %s", qr.Category)
	}
	if qr.ClientIP != "10.0.0.5" {
		t.Fatalf("expected client IP 10.0.0.5, got %s", qr.ClientIP)
	}
	if qr.Domain != "www.evil.com" {
		t.Fatalf("expected domain www.evil.com, got %s", qr.Domain)
	}
}

func TestEngineAllowlistBypass(t *testing.T) {
	c := NewFilterConfig()
	c.Enabled = true
	c.Allowlist["trusted.com"] = true
	c.Blocklist.AddRule(&Rule{ID: "1", Domain: "trusted.com", Action: ActionBlock, Category: "test"})

	e := NewEngine(c)
	qr := e.Evaluate("www.trusted.com", "10.0.0.1")
	if qr.Action != ActionAllow {
		t.Fatalf("expected allow due to allowlist bypass, got %s", qr.Action)
	}
	if qr.Rule != nil {
		t.Fatal("expected no rule due to allowlist bypass")
	}
}

func TestEngineNoMatchAllows(t *testing.T) {
	c := NewFilterConfig()
	c.Enabled = true
	c.Blocklist.AddRule(&Rule{ID: "1", Domain: "evil.com", Action: ActionBlock, Category: "malware"})

	e := NewEngine(c)
	qr := e.Evaluate("good.com", "10.0.0.9")
	if qr.Action != ActionAllow {
		t.Fatalf("expected allow for non-matching domain, got %s", qr.Action)
	}
}

func TestStats(t *testing.T) {
	c := NewFilterConfig()
	c.Enabled = true
	c.Blocklist.AddRule(&Rule{ID: "1", Domain: "evil.com", Action: ActionBlock, Category: "malware", Enabled: true})
	c.Blocklist.AddRule(&Rule{ID: "2", Domain: "ads.com", Action: ActionBlock, Category: "ads", Enabled: true})

	e := NewEngine(c)

	e.Evaluate("evil.com", "10.0.0.1")   // blocked, malware
	e.Evaluate("ads.com", "10.0.0.2")    // blocked, ads
	e.Evaluate("good.com", "10.0.0.3")   // allowed

	st := e.Stats()
	if st.TotalQueries != 3 {
		t.Fatalf("expected 3 total, got %d", st.TotalQueries)
	}
	if st.BlockedQueries != 2 {
		t.Fatalf("expected 2 blocked, got %d", st.BlockedQueries)
	}
	if st.AllowedQueries != 1 {
		t.Fatalf("expected 1 allowed, got %d", st.AllowedQueries)
	}
	if st.ByCategory["malware"] != 1 {
		t.Fatalf("expected 1 malware block, got %d", st.ByCategory["malware"])
	}
	if st.ByCategory["ads"] != 1 {
		t.Fatalf("expected 1 ads block, got %d", st.ByCategory["ads"])
	}
}

func TestStatsSnapshotIsCopy(t *testing.T) {
	e := NewEngine(NewFilterConfig())
	e.Evaluate("a.com", "10.0.0.1")
	s1 := e.Stats()
	s1.ByCategory["test"] = 999
	s2 := e.Stats()
	if s2.ByCategory["test"] != 0 {
		t.Fatal("expected snapshot to be isolated copy")
	}
}

func TestEngineEnableToggle(t *testing.T) {
	e := NewEngine(NewFilterConfig())
	e.Enable(true)
	if !e.Config().Enabled {
		t.Fatal("expected enabled after Enable(true)")
	}
	e.Enable(false)
	if e.Config().Enabled {
		t.Fatal("expected disabled after Enable(false)")
	}
}

func TestEngineAllowlistAddRemove(t *testing.T) {
	e := NewEngine(NewFilterConfig())
	e.Enable(true)
	e.Blocklist().AddRule(&Rule{ID: "1", Domain: "bypass.com", Action: ActionBlock, Category: "test", Enabled: true})

	// Blocked before allowlist
	if qr := e.Evaluate("bypass.com", "10.0.0.1"); qr.Action != ActionBlock {
		t.Fatalf("expected block before allowlist, got %s", qr.Action)
	}

	e.AddAllowlistDomain("bypass.com")
	if qr := e.Evaluate("bypass.com", "10.0.0.1"); qr.Action != ActionAllow {
		t.Fatalf("expected allow after allowlist add, got %s", qr.Action)
	}

	e.RemoveAllowlistDomain("bypass.com")
	if qr := e.Evaluate("bypass.com", "10.0.0.1"); qr.Action != ActionBlock {
		t.Fatalf("expected block after allowlist remove, got %s", qr.Action)
	}
}
