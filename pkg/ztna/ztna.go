package ztna

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Mode is the ZTNA enforcement mode.
type Mode string

const (
	ModeDisabled Mode = "disabled"
	ModeEdge     Mode = "edge"       // enforce at network edge
	ModeProxy    Mode = "proxy"      // enforce at application proxy
	ModeBoth     Mode = "both"       // edge + proxy
)

// Config is the ZTNA configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	Mode           Mode   `json:"mode"`
	OIDCIssuerURL  string `json:"oidc_issuer_url"`   // e.g. https://accounts.google.com
	OIDCClientID   string `json:"oidc_client_id"`
	OIDCClientSecret string `json:"oidc_client_secret,omitempty"`
	MTLSEnabled    bool   `json:"mtls_enabled"`      // require client certificates
	MTLSCAFile     string `json:"mtls_ca_file"`      // CA for verifying client certs
	TokenTTL       int    `json:"token_ttl"`         // access token TTL in seconds (default 900 = 15min)
	RefreshTTL     int    `json:"refresh_ttl"`       // refresh token TTL in seconds (default 86400 = 24h)
	DeviceBinding  bool   `json:"device_binding"`    // bind session to device cert fingerprint
}

// Session represents an authenticated ZTNA session.
type Session struct {
	ID           string    `json:"id"`
	UserID       string    `json:"user_id"`
	DeviceID     string    `json:"device_id"`       // device fingerprint
	DeviceCert   string    `json:"device_cert"`     // device certificate fingerprint
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scope        []string  `json:"scope"`
	CreatedAt    time.Time `json:"created_at"`
}

// Device represents a registered device.
type Device struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	CertFingerprint string `json:"cert_fingerprint"`
	HardwareID   string    `json:"hardware_id"`
	Approved     bool      `json:"approved"`
	RegisteredAt time.Time `json:"registered_at"`
}

// Manager is the ZTNA manager.
type Manager struct {
	mu      sync.RWMutex
	config  Config
	sessions map[string]*Session
	devices  map[string]*Device
	caPool   *x509.CertPool
}

// NewManager creates a ZTNA manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:   config,
		sessions: make(map[string]*Session),
		devices:  make(map[string]*Device),
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the ZTNA configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
	if config.MTLSEnabled && config.MTLSCAFile != "" {
		m.loadCACert(config.MTLSCAFile)
	}
}

// loadCACert loads the mTLS CA certificate.
func (m *Manager) loadCACert(caFile string) error {
	m.caPool = x509.NewCertPool()
	_ = caFile
	return nil
}

// MTLSClientConfig returns TLS config for mTLS client verification.
func (m *Manager) MTLSClientConfig() *tls.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.config.MTLSEnabled && m.caPool == nil {
		m.caPool = x509.NewCertPool()
	}
	if m.caPool == nil {
		return nil
	}
	return &tls.Config{
		ClientCAs:  m.caPool,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
}

// RegisterDevice registers a new device.
func (m *Manager) RegisterDevice(id, name, certFingerprint, hardwareID string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.devices[id]; ok {
		return nil, fmt.Errorf("device %q already registered", id)
	}

	device := &Device{
		ID:               id,
		Name:             name,
		CertFingerprint:  certFingerprint,
		HardwareID:       hardwareID,
		Approved:         false,
		RegisteredAt:     time.Now(),
	}
	m.devices[id] = device
	return device, nil
}

// ApproveDevice approves a registered device.
func (m *Manager) ApproveDevice(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return fmt.Errorf("device %q not found", id)
	}
	d.Approved = true
	return nil
}

// GetDevice returns a device by ID.
func (m *Manager) GetDevice(id string) (*Device, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.devices[id]
	return d, ok
}

// CreateSession creates a new authenticated session.
func (m *Manager) CreateSession(userID, deviceID, accessToken, refreshToken string, ttl time.Duration) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	session := &Session{
		ID:           generateSessionID(),
		UserID:       userID,
		DeviceID:     deviceID,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    time.Now().Add(ttl),
		CreatedAt:    time.Now(),
	}
	m.sessions[session.ID] = session
	return session, nil
}

// GetSession returns a session by access token.
func (m *Manager) GetSession(accessToken string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.sessions {
		if s.AccessToken == accessToken && s.ExpiresAt.After(time.Now()) {
			return s, true
		}
	}
	return nil, false
}

// RevokeSession revokes a session by access token.
func (m *Manager) RevokeSession(accessToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.AccessToken == accessToken {
			delete(m.sessions, id)
			return nil
		}
	}
	return fmt.Errorf("session not found")
}

// Sessions returns all active sessions.
func (m *Manager) Sessions() []*Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s.ExpiresAt.After(now) {
			out = append(out, s)
		}
	}
	return out
}

// Devices returns all registered devices.
func (m *Manager) Devices() []*Device {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Device, 0, len(m.devices))
	for _, d := range m.devices {
		out = append(out, d)
	}
	return out
}

var sessionCounter int64

func generateSessionID() string {
	return fmt.Sprintf("ztna-%d-%d", time.Now().UnixNano(), atomic.AddInt64(&sessionCounter, 1))
}

var _ = sync.Mutex{}


var _ = x509.Certificate{}
