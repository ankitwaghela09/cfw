package iot

import (
	"testing"
)

func TestInspectorConfig(t *testing.T) {
	i := NewInspector(Config{Enabled: true, ModbusEnabled: true, BACnetEnabled: true, MQTTEnabled: true})
	cfg := i.Config()
	if !cfg.Enabled || !cfg.ModbusEnabled || !cfg.BACnetEnabled || !cfg.MQTTEnabled {
		t.Fatal("config not applied correctly")
	}
}

func TestInspectorAddRemoveRule(t *testing.T) {
	i := NewInspector(Config{Enabled: true})
	r := &Rule{ID: "rule-1", Name: "Modbus Read", Protocol: ProtocolModbusTCP, Action: ActionBlock, Enabled: true}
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
	i := NewInspector(Config{Enabled: true, ModbusEnabled: true, BACnetEnabled: true, MQTTEnabled: true})
	i.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Modbus Read",
		Protocol: ProtocolModbusTCP,
		Pattern:  `\x00\x01`,
		Action:   ActionBlock,
		Enabled:  true,
	})

	rule, action, matched := i.Evaluate(ProtocolModbusTCP, []byte("\x00\x01"))
	if action != ActionBlock || rule == nil || rule.ID != "rule-1" || !matched {
		t.Fatalf("expected block rule-1, got action=%s rule=%+v matched=%v", action, rule, matched)
	}

	rule, action, matched = i.Evaluate(ProtocolMQTT, []byte("test"))
	if action != ActionAllow || rule != nil || matched {
		t.Fatalf("expected allow no match, got action=%s rule=%+v matched=%v", action, rule, matched)
	}
}

func TestInspectorDisabled(t *testing.T) {
	i := NewInspector(Config{Enabled: false})
	i.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Test",
		Protocol: ProtocolModbusTCP,
		Pattern:  `\x00\x01`,
		Action:   ActionBlock,
		Enabled:  true,
	})
	rule, action, matched := i.Evaluate(ProtocolModbusTCP, []byte("\x00\x01"))
	if action != ActionAllow || matched {
		t.Fatalf("expected allow when disabled, got action=%s matched=%v", action, matched)
	}
	if rule != nil {
		t.Fatal("expected no rule matched when disabled")
	}
}

func TestInspectorEnableDisableRule(t *testing.T) {
	i := NewInspector(Config{Enabled: true})
	i.AddRule(&Rule{
		ID:       "rule-1",
		Name:     "Test",
		Protocol: ProtocolModbusTCP,
		Pattern:  `\x00\x01`,
		Action:   ActionBlock,
		Enabled:  true,
	})
	_, action, matched := i.Evaluate(ProtocolModbusTCP, []byte("\x00\x01"))
	if !matched || action != ActionBlock {
		t.Fatal("expected block match")
	}
	i.EnableRule("rule-1", false)
	_, action, matched = i.Evaluate(ProtocolModbusTCP, []byte("\x00\x01"))
	if matched || action != ActionAllow {
		t.Fatalf("expected allow after disabling rule, got action=%s matched=%v", action, matched)
	}
}
