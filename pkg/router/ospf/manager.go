// Package ospf implements OSPF (Open Shortest Path First) for the cfw router.
package ospf

import (
	"fmt"
	"net"
	"sync"
)

// RouteWriter is implemented by the router to inject OSPF routes.
type RouteWriter interface {
	AddRoute(dest, gateway, iface string, metric uint32, adminDist uint32)
	RemoveRoute(dest string)
}

// OSPFConfig is OSPF configuration (standalone, no router import).
type OSPFConfig struct {
	RouterID   string     `json:"router_id"`
	Areas      []OSPFArea `json:"areas"`
	Interfaces []OSPFInterface `json:"interfaces"`
	Redistribute []string `json:"redistribute"`
	AuthMD5    string   `json:"auth_md5,omitempty"`
	Enabled    bool     `json:"enabled"`
}

// OSPFArea is an OSPF area.
type OSPFArea struct {
	AreaID string `json:"area_id"`
}

// OSPFInterface is an OSPF-enabled interface.
type OSPFInterface struct {
	Interface string `json:"interface"`
	AreaID    string `json:"area_id"`
	Cost      uint16 `json:"cost"`
}

// Manager manages OSPF areas and interfaces.
type Manager struct {
	cfg     *OSPFConfig
	writer  RouteWriter
	mu      sync.RWMutex
	running bool
	areas   map[string]*Area
}

// Area represents an OSPF area.
type Area struct {
	AreaID  string
	Routers map[string]*OSPFRouter
}

// OSPFRouter represents an OSPF router within an area.
type OSPFRouter struct {
	RouterID    string
	Interfaces  []*OSPFInterface
}

// InterfaceState is the OSPF interface state.
type InterfaceState string

const (
	InterfaceStateDown      InterfaceState = "Down"
	InterfaceStateLoopback  InterfaceState = "Loopback"
	InterfaceStateWaiting   InterfaceState = "Waiting"
	InterfaceStatePointToPoint InterfaceState = "PointToPoint"
	InterfaceStateDR        InterfaceState = "DR"
	InterfaceStateBackupDR  InterfaceState = "BackupDR"
	InterfaceStateDROther   InterfaceState = "DR Other"
)

// NewManager creates an OSPF manager.
func NewManager(cfg *OSPFConfig, writer RouteWriter) *Manager {
	areas := make(map[string]*Area)
	for _, a := range cfg.Areas {
		areas[a.AreaID] = &Area{AreaID: a.AreaID, Routers: make(map[string]*OSPFRouter)}
	}
	return &Manager{
		cfg:    cfg,
		writer: writer,
		areas:  areas,
	}
}

// Start initializes OSPF.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return fmt.Errorf("OSPF already running")
	}
	m.running = true
	return nil
}

// Stop terminates OSPF.
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	m.running = false
	return nil
}

// Reconfigure updates OSPF configuration.
func (m *Manager) Reconfigure(cfg *OSPFConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	return nil
}

// AreaState returns the state of an area.
func (m *Manager) AreaState(areaID string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.areas[areaID]
	if !ok {
		return "", false
	}
	return a.AreaID, ok
}

// NeighborCount returns the number of OSPF neighbors.
func (m *Manager) NeighborCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, a := range m.areas {
		count += len(a.Routers)
	}
	return count
}

// AdvertiseNetwork originates a network into OSPF.
func (m *Manager) AdvertiseNetwork(cidr string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.running {
		return fmt.Errorf("OSPF not running")
	}
	_, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	return nil
}

var _ = sync.Mutex{}
