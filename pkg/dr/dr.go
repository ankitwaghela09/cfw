package dr

import (
	"sync"
	"time"
)

// Mode is the DR mode.
type Mode string

const (
	ModeActiveActive Mode = "active_active"
	ModeActivePassive Mode = "active_passive"
)

// Config is the Disaster Recovery configuration.
type Config struct {
	Enabled         bool   `json:"enabled"`
	Mode            Mode   `json:"mode"`
	RemoteSiteURL   string `json:"remote_site_url"`    // peer site URL
	RPOSeconds      int    `json:"rpo_seconds"`        // recovery point objective (default 300 = 5 min)
	RTOSeconds      int    `json:"rto_seconds"`        // recovery time objective (default 1800 = 30 min)
	ReplicationMode string `json:"replication_mode"`   // async, sync, or both
}

// SiteStatus is the status of a site.
type SiteStatus string

const (
	SiteStatusOnline   SiteStatus = "online"
	SiteStatusDegraded SiteStatus = "degraded"
	SiteStatusOffline  SiteStatus = "offline"
)

// Manager manages Disaster Recovery.
type Manager struct {
	mu      sync.RWMutex
	config  Config
	local   SiteStatus
	remote  SiteStatus
	lastSync time.Time
}

// NewManager creates a DR manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:   config,
		local:    SiteStatusOnline,
		remote:   SiteStatusOnline,
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the DR configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// SetLocalStatus sets the local site status.
func (m *Manager) SetLocalStatus(status SiteStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.local = status
}

// SetRemoteStatus sets the remote site status.
func (m *Manager) SetRemoteStatus(status SiteStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remote = status
}

// GetStatus returns the status of both sites.
func (m *Manager) GetStatus() (local, remote SiteStatus) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.local, m.remote
}

// SetLastSync updates the last sync timestamp.
func (m *Manager) SetLastSync(t time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSync = t
}

// LastSync returns the last sync timestamp.
func (m *Manager) LastSync() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastSync
}

// CanFailover reports whether failover is possible (remote site is online).
func (m *Manager) CanFailover() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.remote == SiteStatusOnline
}

// CanFailback reports whether failback is possible (local site is online).
func (m *Manager) CanFailback() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.local == SiteStatusOnline
}
