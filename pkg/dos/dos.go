package dos

import (
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

// Action is the verdict a DoS profile returns on a match.
type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
	ActionAlert Action = "alert"
)

// ErrNotFound is returned when a profile ID does not exist.
var ErrNotFound = errors.New("profile not found")

// ErrDuplicate is returned when a profile ID already exists.
var ErrDuplicate = errors.New("profile already exists")

// ErrInvalidThreshold is returned when a flood threshold is not positive.
var ErrInvalidThreshold = errors.New("threshold must be positive")

// AnomalyConfig configures anomaly detection.
type AnomalyConfig struct {
	Enabled           bool          `json:"enabled"`
	DetectMalformed   bool          `json:"detect_malformed"`
	DetectInvalidFlags bool         `json:"detect_invalid_flags"`
	Action            Action        `json:"action"`
	BlockFor          time.Duration `json:"block_for"`
}

// FloodConfig configures a per-protocol flood threshold.
type FloodConfig struct {
	Protocol string        `json:"protocol"` // syn, udp, icmp
	Threshold int           `json:"threshold"` // packets per second
	Action    Action        `json:"action"`
	BlockFor  time.Duration `json:"block_for"`
}

// RateLimitConfig configures per-source-IP rate limiting.
type RateLimitConfig struct {
	Enabled  bool          `json:"enabled"`
	MaxConns int           `json:"max_conns"`
	BlockFor time.Duration `json:"block_for"`
}

// DoSProfile is a named DoS protection profile.
type DoSProfile struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Enabled   bool              `json:"enabled"`
	Anomaly   AnomalyConfig     `json:"anomaly"`
	Floods    []FloodConfig     `json:"floods"`
	RateLimit RateLimitConfig   `json:"rate_limit"`
}

// PacketInfo describes a packet for DoS evaluation.
type PacketInfo struct {
	SrcIP       net.IP
	Proto       string // tcp, udp, icmp
	IsSYN       bool
	IsMalformed bool
	InvalidFlags bool
	Timestamp   time.Time
}

// EvalResult is the outcome of evaluating a packet against a profile.
type EvalResult struct {
	Action Action
	Reason string
	Blocked bool
}

// Engine holds DoS profiles and tracks recent packet counts per source IP.
type Engine struct {
	mu      sync.RWMutex
	profiles map[string]*DoSProfile
	// recent holds timestamps of recent packets per source IP per protocol.
	recent map[string]map[string][]time.Time
	// blocked holds source IPs currently blocked and until when.
	blocked map[string]time.Time
}

// NewEngine creates an empty DoS engine.
func NewEngine() *Engine {
	return &Engine{
		profiles: make(map[string]*DoSProfile),
		recent:   make(map[string]map[string][]time.Time),
		blocked:  make(map[string]time.Time),
	}
}

// AddProfile inserts a profile. Returns ErrDuplicate if ID exists.
func (e *Engine) AddProfile(p *DoSProfile) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if p.ID == "" {
		return errors.New("profile id required")
	}
	for _, f := range p.Floods {
		if f.Threshold <= 0 {
			return ErrInvalidThreshold
		}
	}
	if _, exists := e.profiles[p.ID]; exists {
		return ErrDuplicate
	}
	e.profiles[p.ID] = p
	return nil
}

// RemoveProfile deletes a profile by ID. Returns ErrNotFound if missing.
func (e *Engine) RemoveProfile(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if _, exists := e.profiles[id]; !exists {
		return ErrNotFound
	}
	delete(e.profiles, id)
	return nil
}

// EnableProfile enables or disables a profile. Returns ErrNotFound if missing.
func (e *Engine) EnableProfile(id string, enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	p, exists := e.profiles[id]
	if !exists {
		return ErrNotFound
	}
	p.Enabled = enabled
	return nil
}

// GetProfile returns a profile by ID. Returns (nil, false) if missing.
func (e *Engine) GetProfile(id string) (*DoSProfile, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	p, exists := e.profiles[id]
	return p, exists
}

// ListProfiles returns all profiles sorted by ID.
func (e *Engine) ListProfiles() []*DoSProfile {
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]*DoSProfile, 0, len(e.profiles))
	for _, p := range e.profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountProfiles returns the number of profiles.
func (e *Engine) CountProfiles() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.profiles)
}

// pruneRecent removes timestamps older than the window for the given key.
func (e *Engine) pruneRecent(key string, now time.Time, window time.Duration) {
	protoMap, ok := e.recent[key]
	if !ok {
		return
	}
	for proto, times := range protoMap {
		cutoff := now.Add(-window)
		valid := times[:0]
		for _, t := range times {
			if !t.Before(cutoff) {
				valid = append(valid, t)
			}
		}
		if len(valid) == 0 {
			delete(protoMap, proto)
		} else {
			protoMap[proto] = valid
		}
	}
	if len(protoMap) == 0 {
		delete(e.recent, key)
	}
}

// recordRecent records a packet timestamp for the source IP/protocol key.
func (e *Engine) recordRecent(srcIP, proto string, t time.Time) {
	protoMap, ok := e.recent[srcIP]
	if !ok {
		protoMap = make(map[string][]time.Time)
		e.recent[srcIP] = protoMap
	}
	protoMap[proto] = append(protoMap[proto], t)
}

// countRecent returns the number of recent packets for srcIP/proto within window.
func (e *Engine) countRecent(srcIP, proto string, now time.Time, window time.Duration) int {
	protoMap, ok := e.recent[srcIP]
	if !ok {
		return 0
	}
	times, ok := protoMap[proto]
	if !ok {
		return 0
	}
	cutoff := now.Add(-window)
	n := 0
	for _, t := range times {
		if !t.Before(cutoff) {
			n++
		}
	}
	return n
}

// IsBlocked returns true if srcIP is currently blocked and the block duration remaining.
func (e *Engine) IsBlocked(srcIP string, now time.Time) (bool, time.Duration) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	until, ok := e.blocked[srcIP]
	if !ok {
		return false, 0
	}
	if now.After(until) {
		return false, 0
	}
	return true, until.Sub(now)
}

// blockSource blocks srcIP for the given duration.
func (e *Engine) blockSource(srcIP string, until time.Time) {
	e.blocked[srcIP] = until
}

// unblockSource removes a block for srcIP.
func (e *Engine) unblockSource(srcIP string) {
	delete(e.blocked, srcIP)
}

// Evaluate evaluates a packet against the enabled profile and returns a verdict.
// The profile id selects which profile to apply. It records the packet for
// rate tracking and returns ActionBlock with a reason when a threshold is
// exceeded or an anomaly is detected.
func (e *Engine) Evaluate(profileID string, pkt PacketInfo) (EvalResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	p, exists := e.profiles[profileID]
	if !exists {
		return EvalResult{}, ErrNotFound
	}
	if !p.Enabled {
		return EvalResult{Action: ActionAllow}, nil
	}

	now := pkt.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	srcIP := pkt.SrcIP.String()

	// If source is currently blocked, keep blocking.
	if until, ok := e.blocked[srcIP]; ok && now.Before(until) {
		return EvalResult{Action: ActionBlock, Reason: "source blocked", Blocked: true}, nil
	}

	// Record this packet for rate tracking.
	e.recordRecent(srcIP, pkt.Proto, now)

	// Anomaly detection.
	if p.Anomaly.Enabled {
		if pkt.IsMalformed && p.Anomaly.DetectMalformed {
			if p.Anomaly.BlockFor > 0 {
				e.blockSource(srcIP, now.Add(p.Anomaly.BlockFor))
			}
			return EvalResult{Action: p.Anomaly.Action, Reason: "malformed packet", Blocked: p.Anomaly.Action == ActionBlock}, nil
		}
		if pkt.InvalidFlags && p.Anomaly.DetectInvalidFlags {
			if p.Anomaly.BlockFor > 0 {
				e.blockSource(srcIP, now.Add(p.Anomaly.BlockFor))
			}
			return EvalResult{Action: p.Anomaly.Action, Reason: "invalid tcp flags", Blocked: p.Anomaly.Action == ActionBlock}, nil
		}
	}

	// Flood detection per protocol.
	for _, f := range p.Floods {
		if f.Protocol != pkt.Proto {
			continue
		}
		window := time.Second
		count := e.countRecent(srcIP, pkt.Proto, now, window)
		if count > f.Threshold {
			until := now.Add(f.BlockFor)
			if f.BlockFor > 0 {
				e.blockSource(srcIP, until)
			}
			return EvalResult{Action: f.Action, Reason: f.Protocol + " flood", Blocked: f.Action == ActionBlock}, nil
		}
	}

	// Per-source connection rate limit.
	if p.RateLimit.Enabled && p.RateLimit.MaxConns > 0 {
		total := 0
		protoMap, ok := e.recent[srcIP]
		if ok {
			for _, times := range protoMap {
				total += len(times)
			}
		}
		if total > p.RateLimit.MaxConns {
			until := now.Add(p.RateLimit.BlockFor)
			if p.RateLimit.BlockFor > 0 {
				e.blockSource(srcIP, until)
			}
			return EvalResult{Action: ActionBlock, Reason: "rate limit exceeded", Blocked: true}, nil
		}
	}

	return EvalResult{Action: ActionAllow}, nil
}

// ClearBlocks removes all active blocks (useful for testing / admin flush).
func (e *Engine) ClearBlocks() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blocked = make(map[string]time.Time)
}

// ClearRecent clears the recent packet history (useful for testing).
func (e *Engine) ClearRecent() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.recent = make(map[string]map[string][]time.Time)
}
