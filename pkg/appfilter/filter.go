package appfilter

import (
	"sync"
)

// Action is the application filter verdict.
type Action string

const (
	ActionAllow AppAction = "allow"
	ActionBlock AppAction = "block"
)

// AppAction is an alias for Action (kept for readability).
type AppAction = Action

// Category is an application category.
type Category string

const (
	CategoryWeb      Category = "web"
	CategoryP2P      Category = "p2p"
	CategoryVoIP     Category = "voip"
	CategoryGaming   Category = "gaming"
	CategoryStreaming Category = "streaming"
	CategoryMail     Category = "mail"
	CategoryDatabase Category = "database"
	CategoryCustom   Category = "custom"
)

// Rule is an application identification rule.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category Category `json:"category"`
	Protocol string   `json:"protocol"`    // tcp, udp, any
	Ports    []uint16 `json:"ports"`       // empty = any port
	Patterns []string `json:"patterns"`    // payload signatures (substring match)
	Action   AppAction `json:"action"`
	Enabled  bool     `json:"enabled"`
}

// Match reports whether the rule matches traffic.
func (r *Rule) Match(proto string, port uint16, payload []byte) bool {
	if r.Protocol != "" && r.Protocol != "any" && r.Protocol != proto {
		return false
	}
	if len(r.Ports) > 0 {
		found := false
		for _, p := range r.Ports {
			if p == port {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(r.Patterns) > 0 {
		payloadStr := string(payload)
		for _, pat := range r.Patterns {
			if stringsContains(payloadStr, pat) {
				return true
			}
		}
		return false // patterns specified but none matched
	}
	return true
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Config is the app filter configuration.
type Config struct {
	Enabled   bool   `json:"enabled"`
	UpdateURL string `json:"update_url"`   // signature feed URL
}

// Filter is the application filter engine.
type Filter struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

// NewFilter creates an app filter.
func NewFilter(config Config) *Filter {
	return &Filter{config: config}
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

// Evaluate identifies the application for traffic.
// Returns the matching rule and action, or Allow if no match.
func (f *Filter) Evaluate(proto string, port uint16, payload []byte) (*Rule, AppAction) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.config.Enabled {
		return nil, ActionAllow
	}

	for _, r := range f.rules {
		if !r.Enabled {
			continue
		}
		if r.Match(proto, port, payload) {
			return r, r.Action
		}
	}
	return nil, ActionAllow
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
