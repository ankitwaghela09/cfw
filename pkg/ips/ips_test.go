package ips

import (
	"testing"
)

func TestIPSRuleMatch(t *testing.T) {
	r := &Rule{
		ID:       "1",
		RuleID:   1001,
		Name:     "Test Rule",
		Protocol: "tcp",
		DstPort:  "80",
		Content:  "EVIL_PAYLOAD",
		Action:   ActionDrop,
		Enabled:  true,
	}

	if !r.Match("tcp", 12345, 80, []byte("payload with EVIL_PAYLOAD inside")) {
		t.Fatal("expected match for TCP/80 with content")
	}
	if r.Match("tcp", 12345, 443, []byte("EVIL_PAYLOAD")) {
		t.Fatal("expected no match for wrong port")
	}
	if r.Match("udp", 12345, 80, []byte("EVIL_PAYLOAD")) {
		t.Fatal("expected no match for wrong protocol")
	}
	if r.Match("tcp", 12345, 80, []byte("clean payload")) {
		t.Fatal("expected no match for missing content")
	}
	if !r.Enabled {
		t.Fatal("expected rule enabled")
	}
}

func TestInspectorEvaluate(t *testing.T) {
	i := NewInspector(Config{Enabled: true, Mode: ActionDrop})
	i.AddRule(&Rule{
		ID:       "1",
		RuleID:   1001,
		Name:     "Test",
		Protocol: "tcp",
		DstPort:  "80",
		Content:  "EVIL",
		Action:   ActionDrop,
		Enabled:  true,
	})

	action, rule := i.Evaluate("tcp", 12345, 80, []byte("payload with EVIL"))
	if action != ActionDrop || rule == nil || rule.ID != "1" {
		t.Fatalf("expected drop, got %v %+v", action, rule)
	}

	action, rule = i.Evaluate("tcp", 12345, 80, []byte("clean"))
	if action != ActionDrop || rule != nil {
		t.Fatalf("expected default action drop, got %v %+v", action, rule)
	}
}

func TestInspectorDisabled(t *testing.T) {
	i := NewInspector(Config{Enabled: false})
	i.AddRule(&Rule{
		ID:       "1",
		RuleID:   1001,
		Name:     "Test",
		Protocol: "tcp",
		DstPort:  "80",
		Content:  "EVIL",
		Action:   ActionDrop,
		Enabled:  true,
	})

	action, _ := i.Evaluate("tcp", 12345, 80, []byte("EVIL"))
	if action != ActionPass {
		t.Fatalf("expected pass when disabled, got %v", action)
	}
}

func TestInspectorAddRemoveRule(t *testing.T) {
	i := NewInspector(Config{Enabled: true})
	i.AddRule(&Rule{ID: "1", RuleID: 1001, Name: "test", Action: ActionDrop, Enabled: true})
	if i.Count() != 1 {
		t.Fatal("expected 1 rule")
	}
	i.RemoveRule("1")
	if i.Count() != 0 {
		t.Fatal("expected 0 rules")
	}
}

func TestInspectorEnableDisableRule(t *testing.T) {
	i := NewInspector(Config{Enabled: true, Mode: ActionPass})
	i.AddRule(&Rule{ID: "1", RuleID: 1001, Name: "test", Action: ActionDrop, Enabled: true})

	action, _ := i.Evaluate("tcp", 12345, 80, []byte("EVIL"))
	if action != ActionDrop {
		t.Fatal("expected drop")
	}

	i.EnableRule("1", false)
	action, _ = i.Evaluate("tcp", 12345, 80, []byte("EVIL"))
	if action != ActionPass {
		t.Fatalf("expected pass (default) when rule disabled, got %v", action)
	}
}
