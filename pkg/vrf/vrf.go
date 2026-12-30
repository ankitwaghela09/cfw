package vrf

import (
	"fmt"
	"net"
	"sync"

	"cfw/pkg/router"
)

// VRF is a virtual routing and forwarding instance - an isolated routing domain.
type VRF struct {
	ID          uint32   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Enabled     bool     `json:"enabled"`
	RouteTable  *router.RouteTable `json:"-"` // not serialized
}

// RouteLeakPolicy controls route leaking between VRFs.
type RouteLeakPolicy struct {
	ID         string   `json:"id"`
	SourceVRF  uint32   `json:"source_vrf"`
	DestVRF    uint32   `json:"dest_vrf"`
	Prefixes   []string `json:"prefixes"`   // prefixes allowed to leak; empty = all
	Action     string   `json:"action"`     // permit/deny
	Enabled    bool     `json:"enabled"`
}

// Manager manages multiple VRF instances.
type Manager struct {
	mu          sync.RWMutex
	vrfs        map[uint32]*VRF
	nextID      uint32
	leakPolicies []*RouteLeakPolicy
}

// NewManager creates a VRF manager with a default VRF (ID 0, "default").
func NewManager() *Manager {
	defaultVRF := &VRF{
		ID:         0,
		Name:       "default",
		Enabled:    true,
		RouteTable: router.NewRouteTable(),
	}
	return &Manager{
		vrfs:     map[uint32]*VRF{0: defaultVRF},
		nextID:   1,
	}
}

// CreateVRF creates a new VRF with its own route table.
func (m *Manager) CreateVRF(name, description string) (*VRF, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, v := range m.vrfs {
		if v.Name == name {
			return nil, fmt.Errorf("VRF %q already exists", name)
		}
	}

	vrf := &VRF{
		ID:           m.nextID,
		Name:         name,
		Description:  description,
		Enabled:      true,
		RouteTable:   router.NewRouteTable(),
	}
	m.vrfs[m.nextID] = vrf
	m.nextID++
	return vrf, nil
}

// GetVRF returns a VRF by ID.
func (m *Manager) GetVRF(id uint32) (*VRF, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.vrfs[id]
	return v, ok
}

// GetVRFByName returns a VRF by name.
func (m *Manager) GetVRFByName(name string) (*VRF, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, v := range m.vrfs {
		if v.Name == name {
			return v, true
		}
	}
	return nil, false
}

// ListVRFs returns all VRFs.
func (m *Manager) ListVRFs() []*VRF {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*VRF, 0, len(m.vrfs))
	for _, v := range m.vrfs {
		out = append(out, v)
	}
	return out
}

// DeleteVRF removes a VRF (cannot delete default VRF 0).
func (m *Manager) DeleteVRF(id uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if id == 0 {
		return fmt.Errorf("cannot delete default VRF")
	}
	if _, ok := m.vrfs[id]; !ok {
		return fmt.Errorf("VRF %d not found", id)
	}
	delete(m.vrfs, id)
	return nil
}

// AddLeakPolicy adds a route-leaking policy between VRFs.
func (m *Manager) AddLeakPolicy(policy *RouteLeakPolicy) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.vrfs[policy.SourceVRF]; !ok {
		return fmt.Errorf("source VRF %d not found", policy.SourceVRF)
	}
	if _, ok := m.vrfs[policy.DestVRF]; !ok {
		return fmt.Errorf("dest VRF %d not found", policy.DestVRF)
	}

	m.leakPolicies = append(m.leakPolicies, policy)
	return nil
}

// RemoveLeakPolicy removes a leak policy by ID.
func (m *Manager) RemoveLeakPolicy(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, p := range m.leakPolicies {
		if p.ID == id {
			m.leakPolicies = append(m.leakPolicies[:i], m.leakPolicies[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("leak policy %q not found", id)
}

// LeakPolicies returns all leak policies.
func (m *Manager) LeakPolicies() []*RouteLeakPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*RouteLeakPolicy, len(m.leakPolicies))
	copy(out, m.leakPolicies)
	return out
}

// Lookup finds the best route for an IP within a specific VRF.
func (m *Manager) Lookup(vrfID uint32, ip net.IP) *router.Route {
	m.mu.RLock()
	defer m.mu.RUnlock()

	v, ok := m.vrfs[vrfID]
	if !ok {
		return nil
	}
	return v.RouteTable.Lookup(ip)
}
