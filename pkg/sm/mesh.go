package sm

import (
	"sync"
	"time"
)

// Mode is the service mesh mode.
type Mode string

const (
	ModeSidecar Mode = "sidecar"
	ModeNode    Mode = "node"
)

// Config is the Service Mesh configuration.
type Config struct {
	Enabled            bool   `json:"enabled"`
	Mode               Mode   `json:"mode"`               // sidecar, node
	PKIProvider        string `json:"pki_provider"`       // vault, cert-manager, or cfw-internal
	CertRotateInterval int    `json:"cert_rotate_interval"` // seconds (default 86400 = 24h)
}

// Service is a mesh service.
type Service struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Namespace string  `json:"namespace"`
	Endpoints []string `json:"endpoints"`
	Enabled  bool     `json:"enabled"`
}

// Manager is the Service Mesh manager.
type Manager struct {
	mu     sync.RWMutex
	config Config
	services map[string]*Service
	certs    map[string]*ServiceCert
}

// ServiceCert is a service certificate.
type ServiceCert struct {
	ServiceID string    `json:"service_id"`
	CertPEM   string    `json:"cert_pem"`
	KeyPEM    string    `json:"key_pem"`
	NotAfter  time.Time `json:"not_after"`
}

// NewManager creates a Service Mesh manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:   config,
		services: make(map[string]*Service),
		certs:    make(map[string]*ServiceCert),
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the mesh configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// AddService adds a mesh service.
func (m *Manager) AddService(svc *Service) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.services[svc.ID] = svc
}

// RemoveService removes a service by ID.
func (m *Manager) RemoveService(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.services, id)
}

// Services returns all mesh services.
func (m *Manager) Services() []*Service {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Service, 0, len(m.services))
	for _, s := range m.services {
		out = append(out, s)
	}
	return out
}

// SetCert sets the certificate for a service.
func (m *Manager) SetCert(cert *ServiceCert) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certs[cert.ServiceID] = cert
}

// GetCert returns the certificate for a service.
func (m *Manager) GetCert(serviceID string) (*ServiceCert, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.certs[serviceID]
	return c, ok
}

// CertNeedsRotation checks if a service cert needs rotation.
func (m *Manager) CertNeedsRotation(serviceID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.certs[serviceID]
	if !ok {
		return false
	}
	return time.Now().After(c.NotAfter.Add(-24 * time.Hour)) // rotate 24h before expiry
}
