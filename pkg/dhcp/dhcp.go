package dhcp

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// ErrNotFound is returned when a pool or lease ID does not exist.
var ErrNotFound = errors.New("not found")

// ErrDuplicate is returned when a pool ID already exists.
var ErrDuplicate = errors.New("duplicate id")

// ErrInvalid is returned when a pool or lease fails validation.
var ErrInvalid = errors.New("invalid dhcp config")

// PoolMode is the mode of a DHCP pool.
type PoolMode string

const (
	// PoolModeServer allocates leases to clients on the local interface.
	PoolModeServer PoolMode = "server"
	// PoolModeRelay forwards DHCP requests to upstream servers.
	PoolModeRelay PoolMode = "relay"
)

// Pool is a DHCPv4 pool configuration.
type Pool struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Interface   string       `json:"interface"`   // local interface name
	Mode        PoolMode     `json:"mode"`        // server or relay
	RangeStart  net.IP       `json:"range_start"` // first leasable IP
	RangeEnd    net.IP       `json:"range_end"`   // last leasable IP
	Gateway     net.IP       `json:"gateway"`     // default gateway for leases
	SubnetMask  net.IPMask   `json:"subnet_mask"` // subnet mask
	DNSServers  []net.IP     `json:"dns_servers"` // DNS servers for leases
	LeaseTime   time.Duration `json:"lease_time"`   // lease duration
	UpstreamServers []net.IP `json:"upstream_servers"` // relay: upstream DHCP servers
	Enabled     bool         `json:"enabled"`
}

// Lease is a recorded DHCP lease.
type Lease struct {
	MACAddress string    `json:"mac_address"`
	IPAddress  net.IP    `json:"ip_address"`
	Hostname   string    `json:"hostname"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// PoolManager holds DHCP pools and their active leases.
type PoolManager struct {
	mu     sync.RWMutex
	pools  map[string]*Pool
	leases map[string]*Lease // key = MAC address
}

// NewPoolManager creates an empty DHCP pool manager.
func NewPoolManager() *PoolManager {
	return &PoolManager{
		pools:  make(map[string]*Pool),
		leases: make(map[string]*Lease),
	}
}

// ---- Pool CRUD ----

// AddPool adds a DHCP pool. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (m *PoolManager) AddPool(p *Pool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := p.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.pools[p.ID]; exists {
		return ErrDuplicate
	}
	m.pools[p.ID] = p
	return nil
}

// RemovePool removes a pool by ID. Returns ErrNotFound if missing.
func (m *PoolManager) RemovePool(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.pools[id]; !exists {
		return ErrNotFound
	}
	delete(m.pools, id)
	return nil
}

// EnablePool enables or disables a pool. Returns ErrNotFound if missing.
func (m *PoolManager) EnablePool(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, exists := m.pools[id]
	if !exists {
		return ErrNotFound
	}
	p.Enabled = enabled
	return nil
}

// GetPool returns a pool by ID. Returns (nil, false) if missing.
func (m *PoolManager) GetPool(id string) (*Pool, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p, exists := m.pools[id]
	return p, exists
}

// ListPools returns all pools sorted by ID.
func (m *PoolManager) ListPools() []*Pool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*Pool, 0, len(m.pools))
	for _, p := range m.pools {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountPools returns the number of pools.
func (m *PoolManager) CountPools() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pools)
}

// ---- Lease management ----

// AllocateLease allocates (or renews) a lease for a MAC address in the given pool.
// Returns the lease or an error if no pool fits / pool disabled / no IPs left.
func (m *PoolManager) AllocateLease(poolID, macAddress, hostname string) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, exists := m.pools[poolID]
	if !exists {
		return nil, ErrNotFound
	}
	if !p.Enabled {
		return nil, errors.New("pool disabled")
	}
	if p.Mode != PoolModeServer {
		return nil, errors.New("pool not in server mode")
	}

	now := time.Now()

	// Renew existing lease for this MAC if still valid.
	if existing, ok := m.leases[macAddress]; ok && existing.ExpiresAt.After(now) {
		existing.Hostname = hostname
		existing.ExpiresAt = now.Add(p.LeaseTime)
		return existing, nil
	}

	// Find a free IP in the pool range.
	ip, err := m.findFreeIP(p, macAddress)
	if err != nil {
		return nil, err
	}

	lease := &Lease{
		MACAddress: macAddress,
		IPAddress:  ip,
		Hostname:   hostname,
		ExpiresAt:  now.Add(p.LeaseTime),
	}
	m.leases[macAddress] = lease
	return lease, nil
}

// GetLease returns the active lease for a MAC address. Returns (nil, false) if none or expired.
func (m *PoolManager) GetLease(macAddress string) (*Lease, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	l, ok := m.leases[macAddress]
	if !ok || l.ExpiresAt.Before(time.Now()) {
		return nil, false
	}
	return l, true
}

// ReleaseLease releases a lease for a MAC address.
func (m *PoolManager) ReleaseLease(macAddress string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.leases[macAddress]; !ok {
		return ErrNotFound
	}
	delete(m.leases, macAddress)
	return nil
}

// ListLeases returns all active (non-expired) leases sorted by MAC address.
func (m *PoolManager) ListLeases() []*Lease {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	out := make([]*Lease, 0, len(m.leases))
	for _, l := range m.leases {
		if l.ExpiresAt.After(now) {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MACAddress < out[j].MACAddress })
	return out
}

// CountLeases returns the number of active leases.
func (m *PoolManager) CountLeases() int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	n := 0
	for _, l := range m.leases {
		if l.ExpiresAt.After(now) {
			n++
		}
	}
	return n
}

// findFreeIP returns an unallocated IP within the pool range.
func (m *PoolManager) findFreeIP(p *Pool, macAddress string) (net.IP, error) {
	start := ipToUint(p.RangeStart)
	end := ipToUint(p.RangeEnd)
	if start == 0 || end == 0 || end < start {
		return nil, ErrInvalid
	}

	// Build a set of currently allocated IPs (active leases).
	allocated := make(map[uint32]bool)
	now := time.Now()
	for _, l := range m.leases {
		if l.ExpiresAt.After(now) {
			allocated[ipToUint(l.IPAddress)] = true
		}
	}

	// If this MAC already has an expired lease, prefer reusing that IP.
	if old, ok := m.leases[macAddress]; ok && !old.ExpiresAt.After(now) {
		if old.IPAddress != nil {
			ui := ipToUint(old.IPAddress)
			if ui >= start && ui <= start && ui <= end {
				return uintToIP(ui), nil
			}
		}
	}

	for ui := start; ui <= end; ui++ {
		if !allocated[ui] {
			return uintToIP(ui), nil
		}
	}
	return nil, errors.New("no free IPs in pool range")
}

// Validate checks the Pool fields.
func (p *Pool) Validate() error {
	if p.ID == "" {
		return errors.New("id required")
	}
	if p.Interface == "" {
		return errors.New("interface required")
	}
	if p.Mode != PoolModeServer && p.Mode != PoolModeRelay {
		return fmt.Errorf("invalid mode %q", p.Mode)
	}
	if p.RangeStart == nil || p.RangeStart.To4() == nil || p.RangeEnd == nil || p.RangeEnd.To4() == nil {
		return errors.New("range_start and range_end must be IPv4")
	}
	start := ipToUint(p.RangeStart)
	end := ipToUint(p.RangeEnd)
	if end < start {
		return errors.New("range_end must be >= range_start")
	}
	if p.Gateway != nil && p.Gateway.To4() == nil {
		return errors.New("gateway must be IPv4")
	}
	if p.SubnetMask == nil {
		return errors.New("subnet_mask required")
	}
	for _, d := range p.DNSServers {
		if d == nil || d.To4() == nil {
			return errors.New("dns_servers must be IPv4")
		}
	}
	if p.LeaseTime <= 0 {
		return errors.New("lease_time must be positive")
	}
	if p.Mode == PoolModeRelay && len(p.UpstreamServers) == 0 {
		return errors.New("upstream_servers required for relay mode")
	}
	return nil
}

func ipToUint(ip net.IP) uint32 {
	if ip == nil || ip.To4() == nil {
		return 0
	}
	b := ip.To4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func uintToIP(ui uint32) net.IP {
	return net.IPv4(byte(ui>>24), byte(ui>>16), byte(ui>>8), byte(ui))
}
