package vpn

import (
	"fmt"
	"time"
)

// Type is the VPN tunnel type.
type Type string

const (
	TypeIPsec  Type = "ipsec"  // site-to-site IPsec tunnel
	TypeWireGuard Type = "wireguard" // remote-access WireGuard tunnel
)

// Status is the operational status of a tunnel.
type Status string

const (
	StatusDown    Status = "down"
	StatusUp      Status = "up"
	StatusConnecting Status = "connecting"
	StatusError   Status = "error"
)

// Tunnel is a VPN tunnel definition.
type Tunnel struct {
	ID            string          `json:"id"`
	Name          string          `json:"name,omitempty"`
	Type          Type            `json:"type"`
	Enabled       bool            `json:"enabled"`
	LocalID       string          `json:"local_id,omitempty"`    // local endpoint identifier (IP or FQDN)
	RemoteID      string          `json:"remote_id,omitempty"`   // remote endpoint identifier
	LocalSubnets  []string        `json:"local_subnets,omitempty"`   // local protected networks (CIDR)
	RemoteSubnets []string        `json:"remote_subnets,omitempty"`  // remote protected networks (CIDR)
	IPsec         *IPsecConfig    `json:"ipsec,omitempty"`       // IPsec config (when type == ipsec)
	WireGuard     *WireGuardConfig `json:"wireguard,omitempty"`   // WireGuard config (when type == wireguard)
	Status        Status          `json:"status"`
	LastUp        *time.Time      `json:"last_up,omitempty"`
	LastDown      *time.Time      `json:"last_down,omitempty"`
	Error         string          `json:"error,omitempty"`
}

// Validate checks required tunnel fields.
func (t *Tunnel) Validate() error {
	if t.ID == "" {
		return fmt.Errorf("tunnel ID is required")
	}
	if t.Name == "" {
		return fmt.Errorf("tunnel name is required")
	}
	if t.Type != TypeIPsec && t.Type != TypeWireGuard {
		return fmt.Errorf("invalid tunnel type %q (ipsec|wireguard)", t.Type)
	}
	if len(t.LocalSubnets) == 0 {
		return fmt.Errorf("at least one local subnet is required")
	}
	if len(t.RemoteSubnets) == 0 {
		return fmt.Errorf("at least one remote subnet is required")
	}
	for _, s := range t.LocalSubnets {
		if _, _, err := parseCIDR(s); err != nil {
			return fmt.Errorf("invalid local subnet %q: %w", s, err)
		}
	}
	for _, s := range t.RemoteSubnets {
		if _, _, err := parseCIDR(s); err != nil {
			return fmt.Errorf("invalid remote subnet %q: %w", s, err)
		}
	}
	return nil
}

// TunnelList is a slice of tunnels.
type TunnelList []*Tunnel

// ByID finds a tunnel by ID, or returns nil.
func (tl TunnelList) ByID(id string) *Tunnel {
	for _, t := range tl {
		if t.ID == id {
			return t
		}
	}
	return nil
}

// TunnelStore persists tunnels.
type TunnelStore interface {
	Tunnels() TunnelList
	GetTunnel(id string) (*Tunnel, bool)
	CreateTunnel(t *Tunnel) error
	UpdateTunnel(id string, t *Tunnel) error
	DeleteTunnel(id string) error
}

// InMemoryStore is an in-memory TunnelStore.
type InMemoryStore struct {
	tunnels map[string]*Tunnel
	order   []string
}

// NewInMemoryStore creates an InMemoryStore.
func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{tunnels: make(map[string]*Tunnel)}
}

func (s *InMemoryStore) Tunnels() TunnelList {
	out := make(TunnelList, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.tunnels[id])
	}
	return out
}

func (s *InMemoryStore) GetTunnel(id string) (*Tunnel, bool) {
	t, ok := s.tunnels[id]
	return t, ok
}

func (s *InMemoryStore) CreateTunnel(t *Tunnel) error {
	if _, exists := s.tunnels[t.ID]; exists {
		return fmt.Errorf("tunnel %q already exists", t.ID)
	}
	cp := *t
	s.tunnels[t.ID] = &cp
	s.order = append(s.order, t.ID)
	return nil
}

func (s *InMemoryStore) UpdateTunnel(id string, t *Tunnel) error {
	if _, exists := s.tunnels[id]; !exists {
		return fmt.Errorf("tunnel %q not found", id)
	}
	cp := *t
	cp.ID = id
	s.tunnels[id] = &cp
	return nil
}

func (s *InMemoryStore) DeleteTunnel(id string) error {
	if _, exists := s.tunnels[id]; !exists {
		return fmt.Errorf("tunnel %q not found", id)
	}
	delete(s.tunnels, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return nil
}
