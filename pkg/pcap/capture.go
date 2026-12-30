package pcap

import (
	"fmt"
	"sync"
	"time"
)

// Filter is a packet capture filter using BPF expressions.
type Filter struct {
	Expression string `json:"expression"` // BPF expression
	Interface  string `json:"interface"`  // Interface to capture on
	SnapLen    int    `json:"snap_len"`   // Snapshot length (bytes per packet)
}

// Config is the packet capture configuration.
type Config struct {
	Enabled      bool   `json:"enabled"`
	CaptureDir   string `json:"capture_dir"`   // Directory for capture files
	MaxFileSize  int64  `json:"max_file_size"` // Max file size before rotation (bytes)
	MaxFiles     int    `json:"max_files"`     // Max number of capture files
}

// CaptureSession is an active packet capture session.
type CaptureSession struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Filter    Filter    `json:"filter"`
	StartTime time.Time `json:"start_time"`
	EndTime   time.Time `json:"end_time,omitempty"`
	PacketCount uint64  `json:"packet_count"`
	ByteCount   uint64  `json:"byte_count"`
	Status      string  `json:"status"` // running, stopped, error
	OutputFile  string  `json:"output_file"` // Output pcap file path
}

// Manager is the packet capture manager.
type Manager struct {
	mu      sync.RWMutex
	config  Config
	sessions map[string]*CaptureSession
	nextID   int
}

// NewManager creates a packet capture manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:    config,
		sessions:  make(map[string]*CaptureSession),
		nextID:    1,
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the capture configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// StartCapture starts a packet capture session.
func (m *Manager) StartCapture(name string, filter Filter) (*CaptureSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	id := fmt.Sprintf("cap-%d", m.nextID)
	m.nextID++

	session := &CaptureSession{
		ID:         id,
		Name:       name,
		Filter:     filter,
		StartTime:  time.Now(),
		Status:     "running",
		PacketCount: 0,
		ByteCount:   0,
	}

	m.sessions[id] = session
	return session, nil
}

// StopCapture stops a capture session.
func (m *Manager) StopCapture(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return fmt.Errorf("capture session %q not found", id)
	}

	s.Status = "stopped"
	s.EndTime = time.Now()
	return nil
}

// GetCapture returns a capture session by ID.
func (m *Manager) GetCapture(id string) (*CaptureSession, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[id]
	return s, ok
}

// Captures returns all capture sessions.
func (m *Manager) Captures() []*CaptureSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*CaptureSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	return out
}

// DeleteCapture removes a capture session.
func (m *Manager) DeleteCapture(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[id]; !ok {
		return fmt.Errorf("capture session %q not found", id)
	}
	delete(m.sessions, id)
	return nil
}

// UpdatePacketCount updates packet/byte counts for a session.
func (m *Manager) UpdatePacketCount(id string, packetCount uint64, byteCount uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		s.PacketCount = packetCount
		s.ByteCount = byteCount
	}
}

// IsRunning returns whether a capture session is running.
func (m *Manager) IsRunning(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[id]
	if !ok {
		return false
	}
	return s.Status == "running"
}
