package dlp

import (
	"fmt"
	"regexp"
	"sync"
)

type Action string

const (
	ActionBlock   Action = "block"
	ActionAlert   Action = "alert"
	ActionEncrypt Action = "encrypt"
	ActionAllow   Action = "allow"
)

type Category string

const (
	CategoryPII        Category = "pii"
	CategoryCreditCard Category = "credit_card"
	CategorySSN        Category = "ssn"
	CategoryCustom     Category = "custom"
)

type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category Category `json:"category"`
	Pattern  string   `json:"pattern"`
	Action   Action   `json:"action"`
	Enabled  bool     `json:"enabled"`
}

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

type Config struct {
	Enabled        bool   `json:"enabled"`
	BlockOnDetect bool  `json:"block_on_detect"`
}

type Inspector struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

func NewInspector(config Config) *Inspector {
	return &Inspector{
		config: config,
	}
}

func (i *Inspector) Config() Config {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.config
}

func (i *Inspector) UpdateConfig(config Config) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.config = config
}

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

func (i *Inspector) Rules() []*Rule {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]*Rule, 0, len(i.rules))
	copy(out, i.rules)
	return out
}

func (i *Inspector) Count() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.rules)
}

// CountRules returns the number of rules.
func (i *Inspector) CountRules() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.rules)
}

// Evaluate checks data against DLP rules.
func (i *Inspector) Evaluate(data []byte) (Action, *Rule, bool) {
	return i.Inspect(data)
}
