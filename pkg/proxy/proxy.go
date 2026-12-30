package proxy

import (
	"sync"
)

// Mode is the proxy mode.
type Mode string

const (
	ModeDisabled   Mode = "disabled"
	ModeTransparent Mode = "transparent"
	ModeExplicit   Mode = "explicit"
)

// Config is the proxy configuration.
type Config struct {
	Enabled    bool   `json:"enabled"`
	Mode       Mode   `json:"mode"`
	ListenAddr string `json:"listen_addr"`    // e.g. "0.0.0.0:3128"
	WAFEnabled bool   `json:"waf_enabled"`
	WAFRules   []string `json:"waf_rules"`     // OWASP Top 10 + custom
	BodyLimit  int    `json:"body_limit"`    // max request body bytes
}

// Rule is a WAF rule.
type Rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Pattern  string `json:"pattern"`   // regex or substring
	Action   string `json:"action"`    // block, warn
	Severity string `json:"severity"`  // low, medium, high, critical
	Enabled  bool   `json:"enabled"`
}

// Proxy is the transparent HTTP proxy + WAF.
type Proxy struct {
	mu     sync.RWMutex
	config Config
	rules  []*Rule
}

// NewProxy creates a proxy instance.
func NewProxy(config Config) *Proxy {
	return &Proxy{
		config: config,
	}
}

// Config returns the current config.
func (p *Proxy) Config() Config {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.config
}

// UpdateConfig replaces the proxy configuration.
func (p *Proxy) UpdateConfig(config Config) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.config = config
}

// AddRule adds a WAF rule.
func (p *Proxy) AddRule(rule *Rule) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules = append(p.rules, rule)
}

// RemoveRule removes a WAF rule by ID.
func (p *Proxy) RemoveRule(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, r := range p.rules {
		if r.ID == id {
			p.rules = append(p.rules[:i], p.rules[i+1:]...)
			return
		}
	}
}

// EvaluateRequest checks an HTTP request against WAF rules.
// Returns block decision and matched rule.
func (p *Proxy) EvaluateRequest(method, url, body string) (bool, *Rule) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if !p.config.WAFEnabled {
		return false, nil
	}

	for _, r := range p.rules {
		if !r.Enabled {
			continue
		}
		if stringsContains(url, r.Pattern) || stringsContains(body, r.Pattern) {
			return true, r
		}
	}
	return false, nil
}

// Rules returns all WAF rules.
func (p *Proxy) Rules() []*Rule {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*Rule, len(p.rules))
	copy(out, p.rules)
	return out
}

// Count returns the number of WAF rules.
func (p *Proxy) Count() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.rules)
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
