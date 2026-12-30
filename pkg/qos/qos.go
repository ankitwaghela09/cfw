package qos

import (
	"fmt"
	"sync"
)

// PolicyClass is the traffic class for QoS.
type PolicyClass string

const (
	ClassCritical PolicyClass = "critical"    // Critical traffic (VoIP, etc.)
	ClassHigh     PolicyClass = "high"        // High priority
	ClassMedium   PolicyClass = "medium"      // Normal priority
	ClassLow      PolicyClass = "low"         // Low priority (bulk transfers)
)

// Rule is a QoS rule.
type Rule struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	SrcZone     string       `json:"src_zone"`
	DstZone     string       `json:"dst_zone"`
	SrcAddr     string       `json:"src_addr"`      // Source address/CIDR
	DstAddr     string       `json:"dst_addr"`      // Destination address/CIDR
	Service     string       `json:"service"`       // Service/protocol
	Class       PolicyClass  `json:"class"`         // Traffic class
	BandwidthKbps uint64     `json:"bandwidth_kbps"` // Bandwidth limit in Kbps
	Priority    int        `json:"priority"`      // Priority (1=highest)
	Enabled     bool       `json:"enabled"`
}

// Match checks if the rule matches traffic.
func (r *Rule) Match(srcZone, dstZone, srcAddr, dstAddr, service string) bool {
	if !r.Enabled {
		return false
	}
	if r.SrcZone != "" && r.SrcZone != srcZone {
		return false
	}
	if r.DstZone != "" && r.DstZone != dstZone {
		return false
	}
	if r.SrcAddr != "" && r.SrcAddr != srcAddr {
		return false
	}
	if r.DstAddr != "" && r.DstAddr != dstAddr {
		return false
	}
	if r.Service != "" && r.Service != service {
		return false
	}
	return true
}

// Config is the QoS configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	DefaultBandwidthKbps uint64 `json:"default_bandwidth_kbps"` // Default bandwidth limit
	MaxBandwidthKbps uint64 `json:"max_bandwidth_kbps"`   // Maximum total bandwidth
}

// Manager is the QoS manager.
type Manager struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

// NewManager creates a QoS manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config: config,
		rules:  make([]*Rule, 0),
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the QoS configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// AddRule adds a QoS rule.
func (m *Manager) AddRule(rule *Rule) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.rules = append(m.rules, rule)
	return nil
}

// RemoveRule removes a rule by ID.
func (m *Manager) RemoveRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for j, r := range m.rules {
		if r.ID == id {
			m.rules = append(m.rules[:j], m.rules[j+1:]...)
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// EnableRule enables or disables a rule.
func (m *Manager) EnableRule(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rules {
		if r.ID == id {
			r.Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// Match finds the matching QoS rule for traffic.
func (m *Manager) Match(srcZone, dstZone, srcAddr, dstAddr, service string) *Rule {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, r := range m.rules {
		if !r.Enabled {
			continue
		}
		if r.Match(srcZone, dstZone, srcAddr, dstAddr, service) {
			return r
		}
	}
	return nil
}

// Rules returns all QoS rules.
func (m *Manager) Rules() []*Rule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Rule, 0, len(m.rules))
	copy(out, m.rules)
	return out
}

// Count returns the number of rules.
func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.rules)
}

// GetBandwidthLimit returns the bandwidth limit for a rule (or default).
func (m *Manager) GetBandwidthLimit(rule *Rule) uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if rule.BandwidthKbps > 0 {
		return rule.BandwidthKbps
	}
	return m.config.DefaultBandwidthKbps
}
