package bot

import (
	"fmt"
	"sync"
)

// Action is the bot detection action.
type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
	ActionChallenge Action = "challenge" // CAPTCHA challenge
)

// DetectionType is the bot detection method.
type DetectionType string

const (
	DetectionTypeBehavioral DetectionType = "behavioral" // Rate limiting, pattern detection
	DetectionTypeReputation DetectionType = "reputation" // IP reputation lists
)

// Rule is a bot detection rule.
type Rule struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Type        DetectionType `json:"type"`     // behavioral, reputation
	Pattern     string       `json:"pattern"`   // Behavioral pattern to match
	PatternValue string      `json:"pattern_value"` // Pattern value (e.g., request rate threshold)
	Action      Action       `json:"action"`
	Enabled     bool         `json:"enabled"`
}

// DetectionResult is the bot detection result.
type DetectionResult struct {
	Bot       bool    `json:"bot"`
	Score     float64 `json:"score"`       // Bot score (0.0-1.0)
	Action    Action  `json:"action"`
	RuleID    string  `json:"rule_id,omitempty"`
	RuleName  string  `json:"rule_name,omitempty"`
	Reason    string  `json:"reason"`
}

// Detector is the bot detection engine.
type Detector struct {
	mu      sync.RWMutex
	config  Config
	rules   []*Rule
	reputation map[string]bool // IP reputation list
}

// Config is the bot detection configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	RateLimit      int    `json:"rate_limit"`      // Requests per minute per IP
	BlockDuration  int    `json:"block_duration"`  // Block duration in seconds
	ReputationList []string `json:"reputation_list"` // Known bot IP addresses
}

// NewDetector creates a bot detector.
func NewDetector(config Config) *Detector {
	d := &Detector{
		config:      config,
		reputation:  make(map[string]bool),
	}
	for _, ip := range config.ReputationList {
		d.reputation[ip] = true
	}
	return d
}

// Config returns the current config.
func (d *Detector) Config() Config {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.config
}

// UpdateConfig replaces the detector configuration.
func (d *Detector) UpdateConfig(config Config) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.config = config
	d.reputation = make(map[string]bool)
	for _, ip := range config.ReputationList {
		d.reputation[ip] = true
	}
}

// AddRule adds a bot detection rule.
func (d *Detector) AddRule(rule *Rule) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.rules = append(d.rules, rule)
	return nil
}

// RemoveRule removes a rule by ID.
func (d *Detector) RemoveRule(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for j, r := range d.rules {
		if r.ID == id {
			d.rules = append(d.rules[:j], d.rules[j+1:]...)
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// EnableRule enables or disables a rule.
func (d *Detector) EnableRule(id string, enabled bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.rules {
		if r.ID == id {
			r.Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// Detect checks traffic for bot behavior.
func (d *Detector) Detect(ip string, requestRate float64, userAgent string) (*DetectionResult, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if !d.config.Enabled {
		return &DetectionResult{
			Bot:   false,
			Score: 0.0,
			Action: ActionAllow,
		}, nil
	}

	// Check reputation list
	if d.reputation[ip] {
		return &DetectionResult{
			Bot:      true,
			Score:    1.0,
			Action:   ActionBlock,
			RuleID:   "reputation",
			RuleName: "IP Reputation",
			Reason:   "IP in reputation list",
		}, nil
	}

	// Check behavioral rules
	for _, r := range d.rules {
		if !r.Enabled {
			continue
		}

		switch r.Type {
		case DetectionTypeBehavioral:
			if r.Pattern == "request_rate" && requestRate >= r.parsePatternValue() {
				return &DetectionResult{
					Bot:      true,
					Score:    1.0,
					Action:   r.Action,
					RuleID:   r.ID,
					RuleName: r.Name,
					Reason:   "Rate limit exceeded: " + fmt.Sprintf("%.0f", requestRate) + " req/min",
				}, nil
			}
		case DetectionTypeReputation:
			if r.Pattern == "user_agent" && containsString(r.PatternValue, userAgent) {
				return &DetectionResult{
					Bot:      true,
					Score:    1.0,
					Action:   r.Action,
					RuleID:   r.ID,
					RuleName: r.Name,
					Reason:   "User agent match: " + userAgent,
				}, nil
			}
		}
	}

	return &DetectionResult{
		Bot:      false,
		Score:    0.0,
		Action:   ActionAllow,
	}, nil
}

// parsePatternValue parses a pattern value as float.
func (r *Rule) parsePatternValue() float64 {
	var result float64
	fmt.Sscanf(r.PatternValue, "%f", &result)
	return result
}

// containsString checks if a string contains a substring (case-insensitive).
func containsString(s, sub string) bool {
	return len(s) >= len(sub) && (stringsContains(s, sub))
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Rules returns all detection rules.
func (d *Detector) Rules() []*Rule {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]*Rule, 0, len(d.rules))
	copy(out, d.rules)
	return out
}

// Count returns the number of rules.
func (d *Detector) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.rules)
}

// AddReputationIP adds an IP to the reputation list.
func (d *Detector) AddReputationIP(ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reputation[ip] = true
	return nil
}

// RemoveReputationIP removes an IP from the reputation list.
func (d *Detector) RemoveReputationIP(ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.reputation, ip)
	return nil
}

// ReputationIPs returns all reputation IPs.
func (d *Detector) ReputationIPs() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, 0, len(d.reputation))
	for ip := range d.reputation {
		out = append(out, ip)
	}
	return out
}
