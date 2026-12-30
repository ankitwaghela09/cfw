package antispam

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

// Action is the antispam action.
type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
	ActionQuarantine Action = "quarantine"
)

// Config is the antispam configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	RBLEnabled     bool   `json:"rbl_enabled"`     // Use RBL checks
	RBLDomains     []string `json:"rbl_domains"`     // RBL domain list (e.g., zen.spamhaus.org)
	BayesianEnabled bool  `json:"bayesian_enabled"` // Use Bayesian filtering
	BayesianThreshold float64 `json:"bayesian_threshold"` // Spam threshold (0.0-1.0)
}

// Message is an email message for spam checking.
type Message struct {
	From     string   `json:"from"`
	To       []string `json:"to"`
	Subject  string   `json:"subject"`
	Body     string   `json:"body"`
	Headers  map[string]string `json:"headers"`
	SourceIP string   `json:"source_ip"` // Sender IP address
}

// Result is the antispam check result.
type Result struct {
	Spam       bool    `json:"spam"`
	Score      float64 `json:"score"`       // Spam score (0.0-1.0)
	Action     Action  `json:"action"`
	Reasons    []string `json:"reasons"`    // Reasons for spam classification
}

// Filter is the antispam filter.
type Filter struct {
	mu     sync.RWMutex
	config Config
	rblDomains map[string]bool
}

// NewFilter creates an antispam filter.
func NewFilter(config Config) *Filter {
	f := &Filter{
		config:    config,
		rblDomains: make(map[string]bool),
	}
	for _, d := range config.RBLDomains {
		f.rblDomains[d] = true
	}
	return f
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
	f.rblDomains = make(map[string]bool)
	for _, d := range config.RBLDomains {
		f.rblDomains[d] = true
	}
}

// Check checks a message for spam.
func (f *Filter) Check(msg *Message) (*Result, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.config.Enabled {
		return &Result{
			Spam:   false,
			Score:  0.0,
			Action: ActionAllow,
		}, nil
	}

	result := &Result{
		Spam:   false,
		Score:  0.0,
		Action: ActionAllow,
	}

	// Check RBL
	if f.config.RBLEnabled && msg.SourceIP != "" {
		if f.checkRBL(msg.SourceIP) {
			result.Spam = true
			result.Score += 0.5
			result.Reasons = append(result.Reasons, "RBL match: "+msg.SourceIP)
		}
	}

	// Check Bayesian filtering
	if f.config.BayesianEnabled {
		score := bayesianScore(msg.Subject + " " + msg.Body)
		result.Score += score
		if score > 0.5 {
			result.Reasons = append(result.Reasons, "Bayesian score: "+formatFloat(score))
		}
	}

	// Determine action
	if result.Spam || result.Score >= f.config.BayesianThreshold {
		result.Spam = true
		result.Action = ActionBlock
	}

	return result, nil
}

// checkRBL checks if an IP is listed in RBL.
func (f *Filter) checkRBL(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}

	// Reverse IP for RBL lookup
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	reversed := parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0]

	for domain := range f.rblDomains {
		lookup := reversed + "." + domain
		_, err := net.LookupHost(lookup)
		if err == nil {
			return true // Listed in RBL
		}
	}
	return false
}

// bayesianScore calculates a simple Bayesian spam score.
func bayesianScore(text string) float64 {
	spamWords := []string{"viagra", "cialis", "lottery", "winner", "congratulations",
		"free money", "click here", "urgent", "act now", "limited time",
		"guaranteed", "no risk", "make money", "earn money", "work from home"}

	textLower := strings.ToLower(text)
	score := 0.0
	for _, word := range spamWords {
		if strings.Contains(textLower, word) {
			score += 0.15
		}
	}

	if score > 1.0 {
		score = 1.0
	}
	return score
}

func formatFloat(f float64) string {
	if f == float64(int(f)) {
		return fmt.Sprintf("%.0f", f)
	}
	return fmt.Sprintf("%.2f", f)
}
