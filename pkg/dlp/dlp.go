package dlp

import (
	"fmt"
	"regexp"
	"sync"
)

// Action is the DLP action.
type Action string

const (
	ActionBlock   Action = "block"      // Block the traffic
	ActionAlert   Action = "alert"      // Log but allow
	ActionEncrypt Action = "encrypt"    // Encrypt and allow
	ActionAllow   Action = "allow"      // Allow the traffic
)

// Category is the DLP category.
type Category string

const (
	CategoryPII       Category = "pii"        // Personally Identifiable Information
	CategoryCreditCard Category = "credit_card" // Credit card numbers
	CategorySSN        Category = "ssn"         // Social Security Numbers
	CategoryCustom     Category = "custom"       // Custom patterns
)

// Rule is a DLP rule.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category Category `json:"category"`
	Pattern  string   `json:"pattern"`   // Regex pattern
	Action   Action   `json:"action"`
	Enabled  bool     `json:"enabled"`
}

// Match checks if the data matches the rule.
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

// Config is the DLP configuration.
type Config struct {
	Enabled    bool   `json:"enabled"`
	BlockOnDetect bool  `json:"block_on_detect"` // Default action when no specific rule matches
}

// Inspector is the DLP inspection engine.
type Inspector struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

// NewInspector creates a DLP inspector.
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

// UpdateConfig replaces the DLP configuration.
func (i *Inspector) UpdateConfig(config Config) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.config = config
}

// AddRule adds a DLP rule.
func (i *Inspector) AddRule(rule *Rule) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	// Validate the pattern compiles
	if _, err := regexp.Compile(rule.Pattern); err != nil {
		return fmt.Errorf("invalid pattern %q: %w", rule.Pattern, err)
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

// Inspect scans data against DLP rules.
func (i *Inspector) Inspect(data []byte) (Action, *Rule, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	if !i.config.Enabled {
		return ActionAllow, nil, false
	}

	for _, r := range i.rules {
		if !r.Enabled {
			continue
		}
		if r.Match(data) {
			return r.Action, r, true
		}
	}

	return ActionAllow, nil, false
}

// Rules returns all DLP rules.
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
