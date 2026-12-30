package webfilter

import (
	"strings"
	"sync"
)

// Action is the web filter verdict.
type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
	ActionWarn  Action = "warn"
)

// Category is a URL category.
type Category string

const (
	CategoryMalware   Category = "malware"
	CategoryPhishing  Category = "phishing"
	CategoryAds       Category = "ads"
	CategorySocial    Category = "social"
	CategoryGambling  Category = "gambling"
	CategoryAdult     Category = "adult"
	CategoryCustom    Category = "custom"
)

// Rule is a web filter rule matching domain patterns.
type Rule struct {
	ID       string   `json:"id"`
	Domain   string   `json:"domain"`   // domain pattern (supports *.example.com wildcard)
	Category Category `json:"category"`
	Action   Action   `json:"action"`
	Enabled  bool     `json:"enabled"`
}

// Match reports whether the rule matches a domain (supports wildcard prefix).
func (r *Rule) Match(domain string) bool {
	domain = strings.ToLower(domain)
	pattern := strings.ToLower(r.Domain)
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[2:]
		return domain == suffix || strings.HasSuffix(domain, "."+suffix)
	}
	return domain == pattern
}

// Config is the web filter configuration.
type Config struct {
	Enabled       bool    `json:"enabled"`
	BypassList    []string `json:"bypass_list"`
	UpdateInterval int     `json:"update_interval"` // seconds
}

// Filter is the web filter engine.
type Filter struct {
	mu      sync.RWMutex
	config  Config
	rules   []*Rule
	bypass  map[string]bool
}

// NewFilter creates a web filter.
func NewFilter(config Config) *Filter {
	return &Filter{
		config: config,
		bypass: make(map[string]bool),
	}
}

// Config returns the current config.
func (f *Filter) Config() Config {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.config
}

// UpdateConfig replaces the filter configuration.
func (f *Filter) UpdateConfig(config Config) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.config = config
	f.rebuildBypass()
}

// rebuildBypass builds the bypass lookup map.
func (f *Filter) rebuildBypass() {
	f.bypass = make(map[string]bool)
	for _, d := range f.config.BypassList {
		f.bypass[strings.ToLower(d)] = true
	}
}

// AddRule adds a filter rule.
func (f *Filter) AddRule(rule *Rule) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = append(f.rules, rule)
}

// RemoveRule removes a rule by ID.
func (f *Filter) RemoveRule(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.rules {
		if r.ID == id {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return
		}
	}
}

// Evaluate checks a domain against filter rules.
// Returns the action and matching rule, or Allow if no match/bypass.
func (f *Filter) Evaluate(domain string) (Action, *Rule) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.config.Enabled {
		return ActionAllow, nil
	}

	// Check bypass list first
	if f.bypass[strings.ToLower(domain)] {
		return ActionAllow, nil
	}

	for _, r := range f.rules {
		if !r.Enabled {
			continue
		}
		if r.Match(domain) {
			return r.Action, r
		}
	}
	return ActionAllow, nil
}

// Rules returns all configured rules.
func (f *Filter) Rules() []*Rule {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]*Rule, len(f.rules))
	copy(out, f.rules)
	return out
}

// Count returns the number of rules.
func (f *Filter) Count() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.rules)
}

var _ = strings.HasPrefix
