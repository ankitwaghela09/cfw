// Package bgp implements BGP (Border Gateway Protocol) for the cfw router.
package bgp

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// RouteWriter is implemented by the router to inject BGP routes.
type RouteWriter interface {
	AddRoute(dest, gateway, iface string, metric uint32, adminDist uint32)
	RemoveRoute(dest string)
}

// SessionManager manages BGP peer sessions.
type SessionManager struct {
	cfg      *BGPConfig
	writer   RouteWriter
	mu       sync.RWMutex
	peers    map[string]*Peer
	running  bool
}

// BGPConfig is BGP configuration (standalone, no router import).
type BGPConfig struct {
	ASN           uint32   `json:"asn"`
	RouterID      string   `json:"router_id"`
	Neighbors     []BGPPeer `json:"neighbors"`
	Networks      []string  `json:"networks"`
	Redistribute  []string  `json:"redistribute"`
	Communities   []string  `json:"communities"`
	Enabled       bool      `json:"enabled"`
}

// BGPPeer is a BGP neighbor.
type BGPPeer struct {
	PeerASN    uint32  `json:"peer_asn"`
	PeerIP     string  `json:"peer_ip"`
	Multihop   bool    `json:"multihop"`
	BFD        bool    `json:"bfd"`
	Description string `json:"description,omitempty"`
}

// Peer represents a BGP peer session.
type Peer struct {
	PeerASN     uint32
	PeerIP      string
	LocalASN    uint32
	LocalIP     string
	Multihop    bool
	BFD         bool
	Description string
	State       PeerState
	Connected   time.Time
	RoutesSent  int
	RoutesRecv  int
}

// PeerState is the BGP FSM state.
type PeerState string

const (
	PeerStateIdle        PeerState = "Idle"
	PeerStateConnect     PeerState = "Connect"
	PeerStateActive      PeerState = "Active"
	PeerStateOpenSent    PeerState = "OpenSent"
	PeerStateOpenConfirm PeerState = "OpenConfirm"
	PeerStateEstablished PeerState = "Established"
)

// NewSessionManager creates a BGP session manager.
func NewSessionManager(cfg *BGPConfig, writer RouteWriter) *SessionManager {
	return &SessionManager{
		cfg:    cfg,
		writer: writer,
		peers:  make(map[string]*Peer),
	}
}

// Start initializes BGP sessions.
func (m *SessionManager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return fmt.Errorf("BGP already running")
	}
	m.running = true
	for _, peer := range m.cfg.Neighbors {
		m.peers[peer.PeerIP] = &Peer{
			PeerASN:    peer.PeerASN,
			PeerIP:     peer.PeerIP,
			LocalASN:   m.cfg.ASN,
			LocalIP:    "",
			Multihop:   peer.Multihop,
			BFD:        peer.BFD,
			Description: peer.Description,
			State:      PeerStateIdle,
		}
	}
	return nil
}

// Stop terminates all BGP sessions.
func (m *SessionManager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	m.running = false
	m.peers = make(map[string]*Peer)
	return nil
}

// Reconfigure updates BGP configuration.
func (m *SessionManager) Reconfigure(cfg *BGPConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	return nil
}

// PeerState returns the state of a peer.
func (m *SessionManager) PeerState(peerIP string) (PeerState, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peers[peerIP]
	if !ok {
		return "", false
	}
	return p.State, ok
}

// EstablishedPeers returns the count of established peers.
func (m *SessionManager) EstablishedPeers() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, p := range m.peers {
		if p.State == PeerStateEstablished {
			count++
		}
	}
	return count
}

// TotalPeers returns the total peer count.
func (m *SessionManager) TotalPeers() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.peers)
}

// AddRoute injects a route into BGP (for redistribution/origination).
func (m *SessionManager) AddRoute(dest, gateway, iface string, metric, adminDist uint32) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.running {
		return fmt.Errorf("BGP not running")
	}
	m.writer.AddRoute(dest, gateway, iface, metric, adminDist)
	return nil
}

// AdvertiseNetwork originates a network into BGP.
func (m *SessionManager) AdvertiseNetwork(cidr string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.running {
		return fmt.Errorf("BGP not running")
	}
	_, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	return nil
}

var _ = time.Second
