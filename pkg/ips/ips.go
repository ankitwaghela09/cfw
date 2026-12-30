package ips

import (
	"fmt"
	"sync"
)

// Action is the IPS verdict.
type Action string

const (
	ActionDrop  Action = "drop"
	ActionAlert Action = "alert"
	ActionPass  Action = "pass"
)

// Rule is an IPS signature rule (Suricata-compatible or custom).
type Rule struct {
	ID       string   `json:"id"`
	RuleID   uint32   `json:"rule_id"`      // Suricata SID
	Rev      uint32   `json:"rev"`          // rule revision
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"`     // tcp, udp, icmp, any
	SrcIP    string   `json:"src_ip"`       // any, CIDR, or IP
	SrcPort  string   `json:"src_port"`     // any, port, or range
	DstIP    string   `json:"dst_ip"`
	DstPort  string   `json:"dst_port"`
	Msg      string   `json:"msg"`          // rule description
	Content  string   `json:"content"`      // payload signature to match
	Action   Action   `json:"action"`       // drop, alert, pass
	Enabled  bool     `json:"enabled"`
	Category string   `json:"category"`     // exploit, malware, scan, etc.
	Severity string   `json:"severity"`     // low, medium, high, critical
}

// Match reports whether the rule matches packet data.
// Simple implementation: checks protocol, ports, and content substring.
func (r *Rule) Match(proto string, srcPort, dstPort uint16, payload []byte) bool {
	if r.Protocol != "" && r.Protocol != "any" && r.Protocol != proto {
		return false
	}
	if r.SrcPort != "" && r.SrcPort != "any" && !portMatches(r.SrcPort, srcPort) {
		return false
	}
	if r.DstPort != "" && r.DstPort != "any" && !portMatches(r.DstPort, dstPort) {
		return false
	}
	if r.Content != "" {
		payloadStr := string(payload)
		if !bytesContains(payloadStr, r.Content) {
			return false
		}
	}
	return true
}

func portMatches(spec string, port uint16) bool {
	if spec == "any" {
		return true
	}
	// Simple single port match
	var p uint16
	_, err := fmt.Sscanf(spec, "%d", &p)
	if err == nil && p == port {
		return true
	}
	return false
}

func bytesContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Config is the IPS configuration.
type Config struct {
	Enabled    bool   `json:"enabled"`
	Mode       Action `json:"mode"`         // drop, alert, pass (default action)
	UpdateURL  string `json:"update_url"`   // signature feed URL
	UpdateInterval int  `json:"update_interval"` // seconds
}

// Inspector is the IPS engine.
type Inspector struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

// NewInspector creates an IPS inspector.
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

// UpdateConfig replaces the IPS configuration.
func (i *Inspector) UpdateConfig(config Config) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.config = config
}

// AddRule adds an IPS rule.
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

// Evaluate checks packet data against all rules.
// Returns the first matching rule's action, or the default action if no match.
func (i *Inspector) Evaluate(proto string, srcPort, dstPort uint16, payload []byte) (Action, *Rule) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	if !i.config.Enabled {
		return ActionPass, nil
	}

	for _, r := range i.rules {
		if !r.Enabled {
			continue
		}
		if r.Match(proto, srcPort, dstPort, payload) {
			return r.Action, r
		}
	}
	return i.config.Mode, nil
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
