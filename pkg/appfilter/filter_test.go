package appfilter

import (
	"testing"
)

func TestAppFilterMatch(t *testing.T) {
	r := &Rule{ID: "1", Name: "HTTP", Protocol: "tcp", Ports: []uint16{80}, Action: ActionAllow, Enabled: true}
	if !r.Match("tcp", 80, nil) || r.Match("tcp", 443, nil) || r.Match("udp", 80, nil) {
		t.Fatal("port/protocol match failed")
	}
}

func TestAppFilterPatternMatch(t *testing.T) {
	r := &Rule{ID: "1", Name: "Custom", Patterns: []string{"BITTORRENT"}, Action: ActionBlock, Enabled: true}
	if !r.Match("tcp", 6881, []byte("BITTORRENT handshake")) || r.Match("tcp", 6881, []byte("HTTP")) {
		t.Fatal("pattern match failed")
	}
}

func TestFilterEvaluate(t *testing.T) {
	f := NewFilter(Config{Enabled: true})
	f.AddRule(&Rule{ID: "1", Name: "P2P", Protocol: "tcp", Ports: []uint16{6881}, Action: ActionBlock, Category: CategoryP2P, Enabled: true})

	rule, action := f.Evaluate("tcp", 6881, nil)
	if rule == nil || action != ActionBlock {
		t.Fatalf("expected block, got %+v %v", rule, action)
	}

	rule, action = f.Evaluate("tcp", 80, nil)
	if rule != nil || action != ActionAllow {
		t.Fatalf("expected allow, got %+v %v", rule, action)
	}
}

func TestFilterDisabled(t *testing.T) {
	f := NewFilter(Config{Enabled: false})
	f.AddRule(&Rule{ID: "1", Name: "P2P", Protocol: "tcp", Ports: []uint16{6881}, Action: ActionBlock, Category: CategoryP2P, Enabled: true})

	_, action := f.Evaluate("tcp", 6881, nil)
	if action != ActionAllow {
		t.Fatalf("expected allow when disabled, got %v", action)
	}
}

func TestFilterAddRemoveRule(t *testing.T) {
	f := NewFilter(Config{Enabled: true})
	f.AddRule(&Rule{ID: "1", Name: "test", Action: ActionAllow, Enabled: true})
	if f.Count() != 1 {
		t.Fatal("expected 1 rule")
	}
	f.RemoveRule("1")
	if f.Count() != 0 {
		t.Fatal("expected 0 rules")
	}
}
