package dnsfilter

import (
	"fmt"
	"strings"
)

// Action is what the filter does with a matching query.
type Action string

const (
	ActionAllow Action = "allow"   // pass query to upstream resolver
	ActionBlock Action = "block"   // return NXDOMAIN / block page IP
)

// Rule is a single filtering rule matching domain suffixes.
type Rule struct {
	ID       string   `json:"id"`
	Domain   string   `json:"domain"`   // domain suffix to match (e.g. "evil.com")
	Action   Action   `json:"action"`   // allow or block
	Category string   `json:"category"` // category name (malware, phishing, ads, custom)
	Enabled  bool     `json:"enabled"`  // rule is active
}

// Match reports whether the rule applies to the given domain.
// Domain suffix matching: blocking "evil.com" also blocks "www.evil.com".
func (r *Rule) Match(domain string) bool {
	domain = strings.ToLower(domain)
	ruleDomain := strings.ToLower(r.Domain)
	if domain == ruleDomain {
		return true
	}
	// Subdomain match: domain ends with ".<rule domain>"
	return strings.HasSuffix(domain, "."+ruleDomain)
}

// String renders the rule for logging/display.
func (r *Rule) String() string {
	return fmt.Sprintf("%s %s (%s)", r.Action, r.Domain, r.Category)
}

// Category is a named group of rules with a severity.
type Category struct {
	Name     string `json:"name"`
	Severity string `json:"severity"` // low, medium, high, critical
}

// Blocklist is a collection of filtering rules evaluated in order.
// First matching rule wins; if no rule matches, the query is allowed.
type Blocklist struct {
	Rules []*Rule `json:"rules"`
}

// Match finds the first matching rule for the domain.
// Returns nil if no rule matches (query allowed by default).
func (b *Blocklist) Match(domain string) *Rule {
	for _, r := range b.Rules {
		if !r.Enabled {
			continue
		}
		if r.Match(domain) {
			return r
		}
	}
	return nil
}

// AddRule appends a rule to the blocklist.
func (b *Blocklist) AddRule(r *Rule) {
	b.Rules = append(b.Rules, r)
}

// RemoveRule removes a rule by ID.
func (b *Blocklist) RemoveRule(id string) {
	for i, r := range b.Rules {
		if r.ID == id {
			b.Rules = append(b.Rules[:i], b.Rules[i+1:]...)
			return
		}
	}
}

// EnableRule sets the enabled flag on a rule by ID.
func (b *Blocklist) EnableRule(id string, enabled bool) {
	for _, r := range b.Rules {
		if r.ID == id {
			r.Enabled = enabled
			return
		}
	}
}

// NewBlocklist creates an empty blocklist.
func NewBlocklist() *Blocklist {
	return &Blocklist{}
}

// FilterConfig holds the complete filter configuration.
type FilterConfig struct {
	Blocklist *Blocklist `json:"blocklist"`
	// Allowlist domains bypass all block rules (exact match only).
	Allowlist map[string]bool `json:"allowlist"`
	// BlockResponseIP is the IP returned for blocked A-record queries.
	// Empty means NXDOMAIN is returned instead.
	BlockResponseIP string `json:"block_response_ip,omitempty"`
	// Enabled toggles filtering on/off globally.
	Enabled bool `json:"enabled"`
}

// NewFilterConfig creates a default filter configuration.
func NewFilterConfig() *FilterConfig {
	return &FilterConfig{
		Blocklist: NewBlocklist(),
		Allowlist: make(map[string]bool),
		Enabled:   false,
	}
}

// IsAllowed reports whether the domain is on the allowlist (bypasses blocking).
func (c *FilterConfig) IsAllowed(domain string) bool {
	domain = strings.ToLower(domain)
	if c.Allowlist[domain] {
		return true
	}
	// Also check parent domains for allowlist
	parts := strings.Split(domain, ".")
	for i := 1; i < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if c.Allowlist[parent] {
			return true
		}
	}
	return false
}
