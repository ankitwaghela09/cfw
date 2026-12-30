package sdwan

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// LinkType is the type of WAN link.
type LinkType string

const (
	LinkTypeEthernet LinkType = "ethernet"
	LinkTypeFiber    LinkType = "fiber"
	LinkTypeCellular LinkType = "cellular"
	LinkTypePPPoE    LinkType = "pppoe"
)

// LinkStatus is the operational status of a WAN link.
type LinkStatus string

const (
	LinkStatusUp      LinkStatus = "up"      // link is healthy and passing traffic
	LinkStatusDown    LinkStatus = "down"    // link is failed
	LinkStatusDegraded LinkStatus = "degraded" // link is up but above loss/latency thresholds
	LinkStatusTesting LinkStatus = "testing" // link is being health-checked
	LinkStatusDisabled LinkStatus = "disabled" // link is administratively disabled
)

// Link is a WAN uplink with health and metric tracking.
type Link struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Type        LinkType     `json:"type"`
	Interface   string       `json:"interface"`   // e.g. "eth1", "sfp1"
	Gateway     string       `json:"gateway"`     // gateway IP for this link
	IPAddress   string       `json:"ip_address,omitempty"`
	Weight      uint16       `json:"weight"`      // load-balancing weight (1-100)
	Enabled     bool         `json:"enabled"`
	Status      LinkStatus   `json:"status"`
	Metrics     *LinkMetrics `json:"metrics,omitempty"`
	HealthCheck *HealthCheck `json:"health_check,omitempty"`
}

// LinkMetrics tracks real-time link quality.
type LinkMetrics struct {
	LatencyMS   float64 `json:"latency_ms"`    // average round-trip latency
	PacketLoss  float64 `json:"packet_loss"`   // packet loss percentage (0-100)
	JitterMS    float64 `json:"jitter_ms"`     // jitter in milliseconds
	BandwidthMB float64 `json:"bandwidth_mb"`  // estimated available bandwidth Mbps
	LastProbe   time.Time `json:"last_probe"`   // timestamp of last health probe
}

// HealthCheck defines how a link's health is probed.
type HealthCheck struct {
	Enabled      bool      `json:"enabled"`
	Type         HealthCheckType `json:"type"`        // ping, tcp, http
	Target       string    `json:"target"`      // target host/IP to probe
	IntervalSec  int       `json:"interval_sec"` // seconds between probes
	TimeoutSec   int       `json:"timeout_sec"`  // seconds before probe times out
	Threshold    int       `json:"threshold"`    // consecutive failures before marking down
	Failures     int       `json:"failures"`     // current consecutive failure count
}

// HealthCheckType is the type of health probe.
type HealthCheckType string

const (
	HealthCheckPing HealthCheckType = "ping"
	HealthCheckTCP  HealthCheckType = "tcp"
	HealthCheckHTTP HealthCheckType = "http"
)

// LinkList is a slice of links.
type LinkList []*Link

// ByID finds a link by ID, or returns nil.
func (ll LinkList) ByID(id string) *Link {
	for _, l := range ll {
		if l.ID == id {
			return l
		}
	}
	return nil
}

// ByInterface finds a link by interface name, or returns nil.
func (ll LinkList) ByInterface(iface string) *Link {
	for _, l := range ll {
		if l.Interface == iface {
			return l
		}
	}
	return nil
}

// IsHealthy reports whether the link is currently healthy (up or degraded).
func (l *Link) IsHealthy() bool {
	return l.Status == LinkStatusUp || l.Status == LinkStatusDegraded
}

// Validate checks required link fields.
func (l *Link) Validate() error {
	if l.ID == "" {
		return fmt.Errorf("link ID is required")
	}
	if l.Name == "" {
		return fmt.Errorf("link name is required")
	}
	if l.Interface == "" {
		return fmt.Errorf("interface is required")
	}
	if l.Gateway == "" {
		return fmt.Errorf("gateway is required")
	}
	if net.ParseIP(l.Gateway) == nil {
		return fmt.Errorf("invalid gateway IP %q", l.Gateway)
	}
	if l.Weight == 0 {
		l.Weight = 10 // default weight
	}
	if l.HealthCheck == nil {
		l.HealthCheck = &HealthCheck{
			Enabled:     true,
			Type:        HealthCheckPing,
			Target:      l.Gateway,
			IntervalSec: 5,
			TimeoutSec:  3,
			Threshold:   3,
		}
	}
	return nil
}

// LinkStore persists links.
type LinkStore interface {
	Links() LinkList
	GetLink(id string) (*Link, bool)
	CreateLink(l *Link) error
	UpdateLink(id string, l *Link) error
	DeleteLink(id string) error
}

// InMemoryStore is an in-memory LinkStore.
type InMemoryStore struct {
	mu    sync.RWMutex
	links map[string]*Link
	order []string
}

// NewInMemoryStore creates an InMemoryStore.
func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{links: make(map[string]*Link)}
}

func (s *InMemoryStore) Links() LinkList {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(LinkList, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.links[id])
	}
	return out
}

func (s *InMemoryStore) GetLink(id string) (*Link, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l, ok := s.links[id]
	return l, ok
}

func (s *InMemoryStore) CreateLink(l *Link) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.links[l.ID]; exists {
		return fmt.Errorf("link %q already exists", l.ID)
	}
	cp := *l
	s.links[l.ID] = &cp
	s.order = append(s.order, l.ID)
	return nil
}

func (s *InMemoryStore) UpdateLink(id string, l *Link) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.links[id]; !exists {
		return fmt.Errorf("link %q not found", id)
	}
	cp := *l
	cp.ID = id
	s.links[id] = &cp
	return nil
}

func (s *InMemoryStore) DeleteLink(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.links[id]; !exists {
		return fmt.Errorf("link %q not found", id)
	}
	delete(s.links, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return nil
}
