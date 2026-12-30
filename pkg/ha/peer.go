package ha

import (
	"fmt"
	"net"
	"time"
)

// Role is the HA role of a peer.
type Role string

const (
	RoleActive  Role = "active"
	RolePassive Role = "passive"
)

// State is the HA state of a peer.
type State string

const (
	StateMaster  State = "master"   // VRRP master (handles traffic)
	StateBackup  State = "backup"   // VRRP backup (standby)
	StateFault   State = "fault"    // peer is unhealthy
	StateUnknown State = "unknown"  // state not yet determined
)

// Peer represents one node in the HA pair.
type Peer struct {
	ID        string    // unique peer identifier
	Name      string    // human-readable name
	Address   string    // management IP address (for config sync / health checks)
	Role      Role      // configured role (active/passive)
	State     State     // current VRRP state
	Priority  int       // VRRP priority (higher wins master)
	VIP       string    // shared virtual IP for failover
	LastSeen  time.Time // last successful health check
	SyncURL   string    // REST API base URL of the peer (e.g. http://10.0.0.2:8443)
	HealthPort int      // health check port; defaults to 8443 if zero
}

// IsHealthy reports whether the peer has been seen recently enough.
func (p *Peer) IsHealthy(threshold time.Duration) bool {
	return time.Since(p.LastSeen) <= threshold
}

// String renders a concise peer summary.
func (p *Peer) String() string {
	return fmt.Sprintf("%s(%s/%s @ %s)", p.Name, p.Role, p.State, p.Address)
}

// Validate checks the peer has the fields needed for HA operation.
func (p *Peer) Validate() error {
	if p.ID == "" {
		return fmt.Errorf("peer ID is required")
	}
	if p.Address == "" {
		return fmt.Errorf("peer address is required")
	}
	if p.Role != RoleActive && p.Role != RolePassive {
		return fmt.Errorf("invalid role %q (active|passive)", p.Role)
	}
	if net.ParseIP(p.Address) == nil {
		return fmt.Errorf("invalid peer address %q", p.Address)
	}
	return nil
}

// Pair is an HA active/passive pair of peers.
type Pair struct {
	Local   *Peer
	Remote  *Peer
	VRouter int // VRRP router ID (1-255), must match on both peers
}

// NewPair builds an active/passive pair. local gets RoleActive, remote RolePassive.
func NewPair(localID, localAddr, remoteID, remoteAddr, vip string, vrouter int) *Pair {
	return &Pair{
		Local: &Peer{
			ID:       localID,
			Name:     localID,
			Address:  localAddr,
			Role:     RoleActive,
			State:    StateUnknown,
			Priority: 100,
			VIP:      vip,
			SyncURL:  fmt.Sprintf("http://%s:8443", localAddr),
		},
		Remote: &Peer{
			ID:       remoteID,
			Name:     remoteID,
			Address:  remoteAddr,
			Role:     RolePassive,
			State:    StateUnknown,
			Priority: 90,
			VIP:      vip,
			SyncURL:  fmt.Sprintf("http://%s:8443", remoteAddr),
		},
		VRouter: vrouter,
	}
}

func (p *Pair) String() string {
	return fmt.Sprintf("%s <-> %s (vrouter %d, VIP %s)", p.Local, p.Remote, p.VRouter, p.Local.VIP)
}
