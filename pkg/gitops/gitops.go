package gitops

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"time"
)

// Config is the GitOps configuration.
type Config struct {
	Enabled       bool   `json:"enabled"`
	RepoURL       string `json:"repo_url"`        // SSH or HTTPS Git URL
	Branch        string `json:"branch"`          // e.g. "main"
	SyncInterval  int    `json:"sync_interval"`   // seconds (default 300)
	AutoRollback  bool   `json:"auto_rollback"`   // auto-rollback on drift
	SecretEncryption bool `json:"secret_encryption"` // age/sops encryption
	AuthMethod    string `json:"auth_method"`     // ssh-key, https-token
}

// ChangeType is the type of config change detected.
type ChangeType string

const (
	ChangeTypeAdded   ChangeType = "added"
	ChangeTypeModified ChangeType = "modified"
	ChangeTypeDeleted ChangeType = "deleted"
)

// ConfigChange represents a detected config change.
type ConfigChange struct {
	Type      ChangeType `json:"type"`
	Path      string     `json:"path"`
	OldHash   string     `json:"old_hash,omitempty"`
	NewHash   string     `json:"new_hash,omitempty"`
	DetectedAt time.Time  `json:"detected_at"`
}

// Manager manages GitOps config synchronization.
type Manager struct {
	mu       sync.RWMutex
	config   Config
	running  bool
	fileHashes map[string]string
	lastSync  time.Time
	changes   []*ConfigChange
	onDrift   func([]*ConfigChange) // callback when drift detected
}

// NewManager creates a GitOps manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:     config,
		fileHashes: make(map[string]string),
		changes:    make([]*ConfigChange, 0),
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the GitOps configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// Start begins the sync loop.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return fmt.Errorf("GitOps manager already running")
	}
	m.running = true
	m.lastSync = time.Now()
	return nil
}

// Stop stops the sync loop.
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	m.running = false
	return nil
}

// Running returns whether the manager is running.
func (m *Manager) Running() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// Sync performs one synchronization cycle.
func (m *Manager) Sync() ([]*ConfigChange, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running {
		return nil, fmt.Errorf("GitOps manager not running")
	}

	// In production, this would clone/pull from Git repo and compare file hashes
	// For now, simulate by checking if any config changed
	changes := m.detectChanges()
	m.lastSync = time.Now()
	m.changes = changes

	if len(changes) > 0 && m.config.AutoRollback {
		// Auto-rollback would revert to last known good config
	}

	return changes, nil
}

// detectChanges simulates detecting config changes by comparing file hashes.
// In production, this would pull from Git and compare file hashes.
func (m *Manager) detectChanges() []*ConfigChange {
	// Placeholder: no actual Git integration in this scaffold
	// Production implementation would:
	// 1. git pull from repo
	// 2. hash each config file
	// 3. compare with stored hashes
	// 4. return changes
	return nil
}

// OnDrift sets the callback invoked when config drift is detected.
func (m *Manager) OnDrift(fn func([]*ConfigChange)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onDrift = fn
}

// Changes returns detected changes from the last sync.
func (m *Manager) Changes() []*ConfigChange {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*ConfigChange, len(m.changes))
	copy(out, m.changes)
	return out
}

// LastSync returns the last sync timestamp.
func (m *Manager) LastSync() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastSync
}

// computeHash computes SHA-256 hash of content.
func computeHash(content []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(content))
}
