package antispam

import (
	"fmt"
	"regexp"
	"sync"
)

// Action is the antispam action.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionBlock   Action = "block"
	ActionQuarantine Action = "quarantine"
)

// Config is the antispam configuration.
type Config struct {
	Enabled            bool   `json:"enabled"`
	RBLEnabled         bool   `json:"rbl_enabled"`
	RBLDomains         []string `json:"rbl_domains"`
	BayesianEnabled    bool   `json:"bayesian_enabled"`
	BayesianThreshold  float64 `json:"bayesian_threshold"`
}

// Message is an email message for antispam checking.
type Message struct {
	From     string   `json:"from"`
	To       []string `json:"to"`
	Subject  string   `json:"subject"`
	Body     string   `json:"body"`
	Headers  map[string]string `json:"headers"`
}

// Result is the antispam filter result.
type Result struct {
	Spam       bool    `json:"spam"`
	Score      float64 `json:"score"`
	Action     Action  `json:"action"`
	Reasons    []string `json:"reasons"`
}

// Rule is an antispam rule.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Pattern  string   `json:"pattern"`
	Action   Action   `json:"action"`
	Enabled  bool     `json:"enabled"`
}

// Match checks if the rule matches a message.
func (r *Rule) Match(subject, body string) bool {
	if !r.Enabled {
		return false
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return false
	}
	return re.MatchString(subject) || re.MatchString(body)
}

// Filter is the antispam filter.
type Filter struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

// NewFilter creates an antispam filter.
func NewFilter(config Config) *Filter {
	return &Filter{
		config: config,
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
}

// AddRule adds an antispam rule.
func (f *Filter) AddRule(rule *Rule) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = append(f.rules, rule)
}

// RemoveRule removes a rule by ID.
func (f *Filter) RemoveRule(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for j, r := range f.rules {
		if r.ID == id {
			f.rules = append(f.rules[:j], f.rules[j+1:]...)
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// EnableRule enables or disables a rule.
func (f *Filter) EnableRule(id string, enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rules {
		if r.ID == id {
			r.Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// Evaluate checks a message against antispam rules.
func (f *Filter) Evaluate(msg *Message) (*Result, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.config.Enabled {
		return &Result{
			Spam:   false,
			Score:  0.0,
			Action: ActionAllow,
		}, nil
	}

	for _, r := range f.rules {
		if !r.Enabled {
			continue
		}
		if r.Match(msg.Subject, msg.Body) {
			return &Result{
				Spam:   true,
				Score:  1.0,
				Action: r.Action,
			}, nil
		}
	}

	return &Result{
		Spam:   false,
		Score:  0.0,
		Action: ActionAllow,
	}, nil
}

// Rules returns all antispam rules.
func (f *Filter) Rules() []*Rule {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]*Rule, 0, len(f.rules))
	copy(out, f.rules)
	return out
}

// Count returns the number of rules.
func (f *Filter) Count() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.rules)
}

// CountRules returns the number of rules.
func (f *Filter) CountRules() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.rules)
}
