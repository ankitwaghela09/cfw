package iot

import (
	"testing"
)

func TestInspectorRuleMatch(t *testing.T) {
	r := &Rule{ID: "1", Name: "Modbus", Protocol: ProtocolModbusTCP, Action: ActionDeny, Enabled: true}
	if r.Protocol != ProtocolModbusTCP || r.Action != ActionDeny {
		t.Fatal("rule fields not set correctly")
	}
}

func TestInspectorEvaluate(t *testing.T) {
	i := NewInspector(Config{Enabled: true})
	i.AddRule(&Rule{ID: "1", Name: "Modbus Block", Protocol: ProtocolModbusTCP, Action: ActionDeny, Enabled: true})

	action, rule := i.Evaluate(ProtocolModbusTCP, []byte{0x01, 0x03, 0x00})
	if action != ActionDeny || rule == nil || rule.ID != "1" {
		t.Fatalf("expected deny, got %v %+v", action, rule)
	}

	action, rule = i.Evaluate(ProtocolMQTT, []byte{0x01, 0x03, 0x00})
	if action != ActionAllow || rule != nil {
		t.Fatalf("expected allow for different protocol, got %v %+v", action, rule)
	}
}

func TestInspectorDisabled(t *testing.T) {
	i := NewInspector(Config{Enabled: false})
	i.AddRule(&Rule{ID: "1", Name: "test", Protocol: ProtocolModbusTCP, Action: ActionDeny, Enabled: true})

	action, _ := i.Evaluate(ProtocolModbusTCP, []byte{})
	if action != ActionAllow {
		t.Fatalf("expected allow when disabled, got %v", action)
	}
}

func TestInspectorAddRemoveRule(t *testing.T) {
	i := NewInspector(Config{Enabled: true})
	i.AddRule(&Rule{ID: "1", Name: "test", Protocol: ProtocolModbusTCP, Action: ActionAllow, Enabled: true})
	if i.Count() != 1 {
		t.Fatal("expected 1 rule")
	}
	i.RemoveRule("1")
	if i.Count() != 0 {
		t.Fatal("expected 0 rules")
	}
}
