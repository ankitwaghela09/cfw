package iot

import (
	"fmt"
	"regexp"
	"sync"
)

// Action is the action taken when an IoT/OT rule matches.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionBlock   Action = "block"
	ActionAlert   Action = "alert"
)

// Protocol is the IoT/OT protocol type.
type Protocol string

const (
	ProtocolModbusTCP Protocol = "modbus_tcp"
	ProtocolBACnetIP  Protocol = "bacnet_ip"
	ProtocolMQTT      Protocol = "mqtt"
)

// Rule is an IoT/OT protocol inspection rule.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Protocol Protocol `json:"protocol"`
	Pattern  string   `json:"pattern"`
	Action   Action   `json:"action"`
	Enabled  bool     `json:"enabled"`
}

// Match checks if the rule matches payload data.
func (r *Rule) Match(data []byte) bool {
	if !r.Enabled {
		return false
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return false
	}
	return re.Match(data)
}

// Config is the IoT/OT security configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	ModbusEnabled  bool   `json:"modbus_enabled"`
	BACnetEnabled  bool   `json:"bacnet_enabled"`
	MQTTEnabled    bool   `json:"mqtt_enabled"`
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

// UpdateConfig replaces the IoT/OT configuration.
func (i *Inspector) UpdateConfig(config Config) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.config = config
}

// AddRule adds an IoT/OT rule.
func (i *Inspector) AddRule(rule *Rule) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	if _, err := regexp.Compile(rule.Pattern); err != nil {
		return fmt.Errorf("invalid pattern %q: %w", rule.Pattern, err)
	}

	for _, r := range i.rules {
		if r.ID == rule.ID {
			return fmt.Errorf("rule %q already exists", rule.ID)
		}
	}
	i.rules = append(i.rules, rule)
	return nil
}

// RemoveRule removes a rule by ID.
func (i *Inspector) RemoveRule(id string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	for j, r := range i.rules {
		if r.ID == id {
			i.rules = append(i.rules[:j], i.rules[j+1:]...)
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// EnableRule enables or disables a rule.
func (i *Inspector) EnableRule(id string, enabled bool) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, r := range i.rules {
		if r.ID == id {
			r.Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// Evaluate checks a message against IoT/OT rules.
func (i *Inspector) Evaluate(proto Protocol, payload []byte) (*Rule, Action, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	if !i.config.Enabled {
		return nil, ActionAllow, false
	}

	for _, r := range i.rules {
		if !r.Enabled || r.Protocol != proto {
			continue
		}
		if r.Match(payload) {
			return r, r.Action, true
		}
	}

	return nil, ActionAllow, false
}

// Rules returns all rules.
func (i *Inspector) Rules() []*Rule {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]*Rule, 0, len(i.rules))
	copy(out, i.rules)
	return out
}

// Count returns the number of rules.
func (i *Inspector) Count() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.rules)
}

// CountRules returns the number of rules.
func (i *Inspector) CountRules() int {
	return i.Count()
}