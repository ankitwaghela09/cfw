package dnsfilter

import (
	"strings"
	"sync"
	"time"
)

// QueryResult is the outcome of filtering a DNS query.
type QueryResult struct {
	Action    Action    `json:"action"`
	Rule      *Rule     `json:"rule,omitempty"`
	Domain    string    `json:"domain"`
	ClientIP  string    `json:"client_ip"`
	Timestamp time.Time `json:"timestamp"`
	Category  string    `json:"category"`
}

// statsData holds the mutable statistics counters (no lock, for safe copying).
type statsData struct {
	TotalQueries   uint64            `json:"total_queries"`
	BlockedQueries uint64            `json:"blocked_queries"`
	AllowedQueries uint64            `json:"allowed_queries"`
	ByCategory     map[string]uint64 `json:"by_category"`
}

// Stats tracks filtering statistics with a lock for concurrent access.
type Stats struct {
	mu   sync.RWMutex
	data statsData
}

// NewStats creates a zeroed Stats.
func NewStats() *Stats {
	return &Stats{
		data: statsData{
			ByCategory: make(map[string]uint64),
		},
	}
}

// Record records a query result.
func (s *Stats) Record(qr *QueryResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.TotalQueries++
	switch qr.Action {
	case ActionBlock:
		s.data.BlockedQueries++
		s.data.ByCategory[qr.Category]++
	case ActionAllow:
		s.data.AllowedQueries++
	}
}

// Snapshot returns a copy of the current stats (safe to use without the lock).
func (s *Stats) Snapshot() statsData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := statsData{
		TotalQueries:   s.data.TotalQueries,
		BlockedQueries: s.data.BlockedQueries,
		AllowedQueries: s.data.AllowedQueries,
		ByCategory:     make(map[string]uint64, len(s.data.ByCategory)),
	}
	for k, v := range s.data.ByCategory {
		out.ByCategory[k] = v
	}
	return out
}

// Engine evaluates DNS queries against the filter configuration.
type Engine struct {
	config *FilterConfig
	stats  *Stats
	mu     sync.RWMutex
}

// NewEngine creates a filter engine with the given config.
func NewEngine(config *FilterConfig) *Engine {
	return &Engine{
		config: config,
		stats:  NewStats(),
	}
}

// Config returns the current filter configuration.
func (e *Engine) Config() *FilterConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config
}

// UpdateConfig replaces the filter configuration.
func (e *Engine) UpdateConfig(config *FilterConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.config = config
}

// Stats returns a snapshot of filtering statistics.
func (e *Engine) Stats() statsData {
	return e.stats.Snapshot()
}

// Evaluate checks a DNS query against the filter and returns the result.
// If filtering is disabled or no rule matches, the query is allowed.
func (e *Engine) Evaluate(domain, clientIP string) QueryResult {
	result := QueryResult{
		Action:    ActionAllow,
		Domain:    domain,
		ClientIP:  clientIP,
		Timestamp: time.Now(),
	}

	e.mu.RLock()
	config := e.config
	e.mu.RUnlock()

	if !config.Enabled {
		e.stats.Record(&result)
		return result
	}

	// Allowlist bypasses all blocking
	if config.IsAllowed(domain) {
		e.stats.Record(&result)
		return result
	}

	// First matching blocklist rule wins
	if rule := config.Blocklist.Match(domain); rule != nil {
		result.Action = ActionBlock
		result.Rule = rule
		result.Category = rule.Category
		e.stats.Record(&result)
		return result
	}

	e.stats.Record(&result)
	return result
}

// Blocklist returns the current blocklist.
func (e *Engine) Blocklist() *Blocklist {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.Blocklist
}

// SetBlocklist replaces the blocklist.
func (e *Engine) SetBlocklist(bl *Blocklist) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.config == nil {
		e.config = NewFilterConfig()
	}
	e.config.Blocklist = bl
}

// Enable toggles filtering globally.
func (e *Engine) Enable(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.config == nil {
		e.config = NewFilterConfig()
	}
	e.config.Enabled = enabled
}

// AddAllowlistDomain adds a domain to the allowlist.
func (e *Engine) AddAllowlistDomain(domain string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.config == nil {
		e.config = NewFilterConfig()
	}
	e.config.Allowlist[strings.ToLower(domain)] = true
}

// RemoveAllowlistDomain removes a domain from the allowlist.
func (e *Engine) RemoveAllowlistDomain(domain string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.config != nil {
		delete(e.config.Allowlist, strings.ToLower(domain))
	}
}
