package sdwan

import (
	"fmt"
	"sync"
	"time"
)

// RouteAction is what SD-WAN does with matched traffic.
type RouteAction string

const (
	RouteActionLink    RouteAction = "link"    // send to specific link
	RouteActionBalance RouteAction = "balance" // load balance across healthy links
	RouteActionFailover RouteAction = "failover" // primary with backup failover
)

// RouteRule binds traffic to a link selection strategy.
type RouteRule struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	SrcZone     string          `json:"src_zone,omitempty"`
	DstZone     string          `json:"dst_zone,omitempty"`
	SrcAddr     []string        `json:"src_addr,omitempty"`
	DstAddr     []string        `json:"dst_addr,omitempty"`
	Service     []string        `json:"service,omitempty"`
	Strategy    SelectionStrategy `json:"strategy"`   // how to pick among healthy links
	Preference  []string        `json:"preference,omitempty"` // preferred link IDs in order
	Action      RouteAction     `json:"action"`
	Enabled     bool            `json:"enabled"`
}

// Manager coordinates link health, selection, and routing.
type Manager struct {
	store     LinkStore
	checker   *HealthChecker
	selector  *LinkSelector
	routes    map[string]*RouteRule
	mu        sync.RWMutex
	running   bool
}

// NewManager creates an SD-WAN manager.
func NewManager(store LinkStore) *Manager {
	links := store.Links()
	return &Manager{
		store:    store,
		checker:  NewHealthChecker(links),
		selector: NewLinkSelector(PrimaryBackup, links),
		routes:   make(map[string]*RouteRule),
	}
}

// Start begins health checking and route management.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return fmt.Errorf("SD-WAN manager already running")
	}
	if err := m.checker.Start(); err != nil {
		return err
	}
	m.running = true
	return nil
}

// Stop halts health checking.
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	m.checker.Stop()
	m.running = false
	return nil
}

// Running returns whether the manager is running.
func (m *Manager) Running() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// LinkStatus returns the current status of all links.
func (m *Manager) LinkStatus() map[string]LinkStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]LinkStatus, len(m.checker.links))
	for id := range m.checker.links {
		out[id] = m.checker.LinkStatusFor(id)
	}
	return out
}

// LinkMetrics returns metrics for all links.
func (m *Manager) LinkMetrics() map[string]*LinkMetrics {
	return m.checker.AllMetrics()
}

// SelectLink picks the best link for a route rule.
// Returns the link and the rule, or nil if no match/healthy link.
func (m *Manager) SelectLink(trafficClass string) (*Link, *RouteRule) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Find matching route rule
	var matched *RouteRule
	for _, r := range m.routes {
		if !r.Enabled {
			continue
		}
		if r.trafficMatches(trafficClass) {
			matched = r
			break
		}
	}

	if matched == nil {
		return nil, nil
	}

	// Temporarily set selector strategy from the rule
	ls := NewLinkSelector(matched.Strategy, m.store.Links())
	link := ls.Select(trafficClass)
	return link, matched
}

// SetRoutes replaces the route rules.
func (m *Manager) SetRoutes(routes map[string]*RouteRule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes = routes
}

// AddRoute adds or updates a route rule.
func (m *Manager) AddRoute(r *RouteRule) error {
	if r.ID == "" {
		return fmt.Errorf("route ID is required")
	}
	if r.Strategy == "" {
		r.Strategy = PrimaryBackup
	}
	if _, err := StrategyFromString(string(r.Strategy)); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes[r.ID] = r
	return nil
}

// DeleteRoute removes a route rule by ID.
func (m *Manager) DeleteRoute(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.routes[id]; !exists {
		return fmt.Errorf("route %q not found", id)
	}
	delete(m.routes, id)
	return nil
}

// GetRoute returns a route rule by ID.
func (m *Manager) GetRoute(id string) (*RouteRule, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.routes[id]
	return r, ok
}

// Routes returns all route rules.
func (m *Manager) Routes() []*RouteRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*RouteRule, 0, len(m.routes))
	for _, r := range m.routes {
		out = append(out, r)
	}
	return out
}

// trafficMatches checks if the rule matches the given traffic class.
// trafficClass is a string like "src_zone=LAN,dst_zone=WAN,service=tcp/443".
func (r *RouteRule) trafficMatches(tc string) bool {
	// Simple substring match for now; in production this would parse 5-tuple fields.
	if r.SrcZone != "" && !contains(tc, "src_zone="+r.SrcZone) {
		return false
	}
	if r.DstZone != "" && !contains(tc, "dst_zone="+r.DstZone) {
		return false
	}
	for _, s := range r.SrcAddr {
		if !contains(tc, "src_addr="+s) {
			return false
		}
	}
	for _, d := range r.DstAddr {
		if !contains(tc, "dst_addr="+d) {
			return false
		}
	}
	for _, svc := range r.Service {
		if !contains(tc, "service="+svc) {
			return false
		}
	}
	return true
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || (len(s) > 0 && (s[:len(sub)] == sub || containsFrom(s, sub))))
}

func containsFrom(s, sub string) bool {
	for i := 1; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Links returns all WAN links.
func (m *Manager) Links() LinkList {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store.Links()
}

// GetLink returns a link by ID.
func (m *Manager) GetLink(id string) (*Link, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store.GetLink(id)
}

// CreateLink creates a new WAN link.
func (m *Manager) CreateLink(l *Link) error {
	if err := l.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.CreateLink(l); err != nil {
		return err
	}
	// Update health checker with new link set
	m.checker = NewHealthChecker(m.store.Links())
	if m.running {
		m.checker.Start()
	}
	return nil
}

// UpdateLink updates an existing WAN link.
func (m *Manager) UpdateLink(id string, l *Link) error {
	if err := l.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.UpdateLink(id, l); err != nil {
		return err
	}
	m.checker = NewHealthChecker(m.store.Links())
	if m.running {
		m.checker.Start()
	}
	return nil
}

// DeleteLink deletes a WAN link by ID.
func (m *Manager) DeleteLink(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.DeleteLink(id); err != nil {
		return err
	}
	m.checker = NewHealthChecker(m.store.Links())
	if m.running {
		m.checker.Start()
	}
	return nil
}

// Status returns the overall SD-WAN status.
func (m *Manager) Status() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	links := make(map[string]interface{}, len(m.checker.links))
	for id, l := range m.checker.links {
		links[id] = map[string]interface{}{
			"name":      l.Name,
			"interface": l.Interface,
			"gateway":   l.Gateway,
			"status":    l.Status,
			"weight":    l.Weight,
			"enabled":   l.Enabled,
			"metrics":   l.Metrics,
		}
	}

	routes := make([]interface{}, 0, len(m.routes))
	for _, r := range m.routes {
		routes = append(routes, map[string]interface{}{
			"id":       r.ID,
			"name":     r.Name,
			"strategy": r.Strategy,
			"action":   r.Action,
			"enabled":  r.Enabled,
		})
	}

	return map[string]interface{}{
		"running":  m.running,
		"links":    links,
		"routes":   routes,
		"links_up": countUp(m.checker.links),
		"links_total": len(m.checker.links),
	}
}

func countUp(links map[string]*Link) int {
	n := 0
	for _, l := range links {
		if l.IsHealthy() {
			n++
		}
	}
	return n
}

// ensureTime is used to avoid unused import warnings in some build tags.
var _ = time.Second
