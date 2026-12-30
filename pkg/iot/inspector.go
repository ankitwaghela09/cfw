package iot

import (
	"sync"
)

// Protocol is the IoT/OT protocol type.
type Protocol string

const (
	ProtocolModbusTCP Protocol = "modbus_tcp"
	ProtocolBACnetIP  Protocol = "bacnet_ip"
	ProtocolMQTT      Protocol = "mqtt"
)

// Severity is the alert severity level.
type Severity string

const (
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rule is an IoT/OT protocol inspection rule.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Protocol Protocol `json:"protocol"`
	Action   Action   `json:"action"`
	Enabled  bool     `json:"enabled"`
}

// Action is the action to take for a matched IoT/OT rule.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
	ActionAlert Action = "alert"
)

// Config is the IoT/OT security configuration.
type Config struct {
	Enabled             bool   `json:"enabled"`
	ModbusTCPEnabled    bool   `json:"modbus_tcp_enabled"`
	BACnetIPEnabled     bool   `json:"bacnet_ip_enabled"`
	MQTTEnabled         bool   `json:"mqtt_enabled"`
	PassiveFingerprint  bool   `json:"passive_fingerprint"`  // passive device fingerprinting only
}

// Inspector is the IoT/OT security inspector.
type Inspector struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

// NewInspector creates an IoT/OT inspector.
func NewInspector(config Config) *Inspector {
	return &Inspector{
		config: config,
	}
}

// Config returns the current config.
func (i *Inspector) Config() Config {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.config
}

// UpdateConfig replaces the inspector configuration.
func (i *Inspector) UpdateConfig(config Config) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.config = config
}

// AddRule adds an IoT/OT rule.
func (i *Inspector) AddRule(rule *Rule) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.rules = append(i.rules, rule)
}

// RemoveRule removes a rule by ID.
func (i *Inspector) RemoveRule(id string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for j, r := range i.rules {
		if r.ID == id {
			i.rules = append(i.rules[:j], i.rules[j+1:]...)
			return
		}
	}
}

// EnableRule toggles a rule.
func (i *Inspector) EnableRule(id string, enabled bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, r := range i.rules {
		if r.ID == id {
			r.Enabled = enabled
			return
		}
	}
}

// Evaluate checks protocol traffic against rules.
func (i *Inspector) Evaluate(proto Protocol, payload []byte) (Action, *Rule) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	if !i.config.Enabled {
		return ActionAllow, nil
	}

	for _, r := range i.rules {
		if !r.Enabled {
			continue
		}
		if r.Protocol == proto && i.matches(r, payload) {
			return r.Action, r
		}
	}
	return ActionAllow, nil
}

func (i *Inspector) matches(r *Rule, payload []byte) bool {
	// Simplified: in production, this would parse protocol-specific PDUs
	return true // match any payload for the protocol
}

// Rules returns all configured rules.
func (i *Inspector) Rules() []*Rule {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]*Rule, len(i.rules))
	copy(out, i.rules)
	return out
}

// Count returns the number of rules.
func (i *Inspector) Count() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.rules)
}
