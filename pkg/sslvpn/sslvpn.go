package sslvpn

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
)

// ErrNotFound is returned when a portal/tunnel/auth method does not exist.
var ErrNotFound = errors.New("not found")

// ErrDuplicate is returned when an ID already exists.
var ErrDuplicate = errors.New("duplicate id")

// ErrInvalid is returned when a config fails validation.
var ErrInvalid = errors.New("invalid sslvpn config")

// AuthMethod is the authentication method for an SSL VPN portal.
type AuthMethod string

const (
	AuthMethodLocal AuthMethod = "local"
	AuthMethodLDAP  AuthMethod = "ldap"
	AuthMethodRADIUS AuthMethod = "radius"
)

// BookmarkType is the type of a web-mode bookmark target.
type BookmarkType string

const (
	BookmarkHTTP  BookmarkType = "http"
	BookmarkHTTPS BookmarkType = "https"
	BookmarkRDP   BookmarkType = "rdp"
	BookmarkVNC   BookmarkType = "vnc"
)

// Bookmark is a web-mode bookmark to an internal resource.
type Bookmark struct {
	Name   string       `json:"name"`   // display name
	Type   BookmarkType `json:"type"`   // http, https, rdp, vnc
	URL    string       `json:"url"`    // target URL (e.g. http://10.0.0.50:8080)
	Icon   string       `json:"icon"`   // icon identifier
	Order  int          `json:"order"`  // display order
	Enabled bool        `json:"enabled"`
}

// Portal is an SSL VPN portal (web mode). Users log in and access bookmarks.
type Portal struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	ListenIP    string       `json:"listen_ip"`    // portal listen address
	ListenPort  uint16       `json:"listen_port"`  // portal listen port
	AuthMethod  AuthMethod   `json:"auth_method"`  // local, ldap, radius
	AuthServer  string       `json:"auth_server"`  // ldap/radius server reference
	Bookmarks   []*Bookmark  `json:"bookmarks"`    // web-mode bookmarks
	DefaultPage string       `json:"default_page"` // default landing page
	Enabled     bool         `json:"enabled"`
}

// Tunnel is an SSL VPN tunnel-mode configuration (TLS-based tunnel).
type Tunnel struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	TunnelSubnet  string   `json:"tunnel_subnet"` // tunnel VPN subnet (e.g. 10.10.10.0/24)
	DNS           []string `json:"dns"`           // DNS servers for tunnel clients
	SplitTunnel   []string `json:"split_tunnel"`  // routes sent through tunnel (CIDRs)
	AuthMethod    AuthMethod `json:"auth_method"`
	AuthServer    string   `json:"auth_server"`
	ClientSubnet  string   `json:"client_subnet"` // client IP pool (e.g. 10.10.10.100-10.10.10.200)
	Enabled       bool     `json:"enabled"`
}

// ClientConfig is an exported SSL VPN client configuration.
type ClientConfig struct {
	PortalURL   string   `json:"portal_url"`   // web-mode portal URL
	TunnelSubnet string  `json:"tunnel_subnet"`
	DNS         []string `json:"dns"`
	SplitTunnel []string `json:"split_tunnel"`
	CA          string   `json:"ca"`           // CA certificate (PEM)
	ClientCert  string   `json:"client_cert"`  // client certificate (PEM)
	ClientKey   string   `json:"client_key"`   // client private key (PEM)
}

// AuthServerRef references an external auth server (LDAP/RADIUS).
type AuthServerRef struct {
	ID       string `json:"id"`
	Type     string `json:"type"` // ldap, radius
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	BindDN   string `json:"bind_dn"`
	BaseDN   string `json:"base_dn"`
	Secret   string `json:"secret"` // shared secret for radius
	Enabled  bool   `json:"enabled"`
}

// Manager holds SSL VPN portals, tunnels, auth servers, and client configs.
type Manager struct {
	mu        sync.RWMutex
	portals   map[string]*Portal
	tunnels   map[string]*Tunnel
	authServers map[string]*AuthServerRef
}

// NewManager creates an empty SSL VPN manager.
func NewManager() *Manager {
	return &Manager{
		portals:     make(map[string]*Portal),
		tunnels:     make(map[string]*Tunnel),
		authServers: make(map[string]*AuthServerRef),
	}
}

// ---- Portal CRUD ----

// AddPortal adds an SSL VPN portal. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (m *Manager) AddPortal(p *Portal) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := p.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.portals[p.ID]; exists {
		return ErrDuplicate
	}
	m.portals[p.ID] = p
	return nil
}

// RemovePortal removes a portal by ID. Returns ErrNotFound if missing.
func (m *Manager) RemovePortal(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.portals[id]; !exists {
		return ErrNotFound
	}
	delete(m.portals, id)
	return nil
}

// EnablePortal enables or disables a portal. Returns ErrNotFound if missing.
func (m *Manager) EnablePortal(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, exists := m.portals[id]
	if !exists {
		return ErrNotFound
	}
	p.Enabled = enabled
	return nil
}

// GetPortal returns a portal by ID. Returns (nil, false) if missing.
func (m *Manager) GetPortal(id string) (*Portal, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p, exists := m.portals[id]
	return p, exists
}

// ListPortals returns all portals sorted by ID.
func (m *Manager) ListPortals() []*Portal {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*Portal, 0, len(m.portals))
	for _, p := range m.portals {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountPortals returns the number of portals.
func (m *Manager) CountPortals() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.portals)
}

// ---- Tunnel CRUD ----

// AddTunnel adds a tunnel-mode config. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (m *Manager) AddTunnel(t *Tunnel) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := t.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.tunnels[t.ID]; exists {
		return ErrDuplicate
	}
	m.tunnels[t.ID] = t
	return nil
}

// RemoveTunnel removes a tunnel by ID. Returns ErrNotFound if missing.
func (m *Manager) RemoveTunnel(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.tunnels[id]; !exists {
		return ErrNotFound
	}
	delete(m.tunnels, id)
	return nil
}

// EnableTunnel enables or disables a tunnel. Returns ErrNotFound if missing.
func (m *Manager) EnableTunnel(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	t, exists := m.tunnels[id]
	if !exists {
		return ErrNotFound
	}
	t.Enabled = enabled
	return nil
}

// GetTunnel returns a tunnel by ID. Returns (nil, false) if missing.
func (m *Manager) GetTunnel(id string) (*Tunnel, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	t, exists := m.tunnels[id]
	return t, exists
}

// ListTunnels returns all tunnels sorted by ID.
func (m *Manager) ListTunnels() []*Tunnel {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountTunnels returns the number of tunnels.
func (m *Manager) CountTunnels() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.tunnels)
}

// ---- AuthServer CRUD ----

// AddAuthServer registers an LDAP/RADIUS auth server.
func (m *Manager) AddAuthServer(a *AuthServerRef) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := a.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.authServers[a.ID]; exists {
		return ErrDuplicate
	}
	m.authServers[a.ID] = a
	return nil
}

// RemoveAuthServer removes an auth server by ID. Returns ErrNotFound if missing.
func (m *Manager) RemoveAuthServer(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.authServers[id]; !exists {
		return ErrNotFound
	}
	delete(m.authServers, id)
	return nil
}

// EnableAuthServer enables or disables an auth server. Returns ErrNotFound if missing.
func (m *Manager) EnableAuthServer(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	a, exists := m.authServers[id]
	if !exists {
		return ErrNotFound
	}
	a.Enabled = enabled
	return nil
}

// GetAuthServer returns an auth server by ID. Returns (nil, false) if missing.
func (m *Manager) GetAuthServer(id string) (*AuthServerRef, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	a, exists := m.authServers[id]
	return a, exists
}

// ListAuthServers returns all auth servers sorted by ID.
func (m *Manager) ListAuthServers() []*AuthServerRef {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*AuthServerRef, 0, len(m.authServers))
	for _, a := range m.authServers {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountAuthServers returns the number of auth servers.
func (m *Manager) CountAuthServers() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.authServers)
}

// ---- Client config export ----

// ExportClientConfig exports a client configuration for a portal/tunnel.
// For web mode it returns the portal URL. For tunnel mode it returns an
// .ovpn-like inline config with CA/client cert/key placeholders.
func (m *Manager) ExportClientConfig(portalID string) (*ClientConfig, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p, exists := m.portals[portalID]
	if !exists {
		return nil, ErrNotFound
	}
	if !p.Enabled {
		return nil, errors.New("portal disabled")
	}

	cfg := &ClientConfig{
		PortalURL: fmt.Sprintf("https://%s:%d/", p.ListenIP, p.ListenPort),
	}

	// If a tunnel is attached (by convention same ID prefix), include tunnel settings.
	for _, t := range m.tunnels {
		if t.ID == portalID || t.Name == p.Name {
			cfg.TunnelSubnet = t.TunnelSubnet
			cfg.DNS = t.DNS
			cfg.SplitTunnel = t.SplitTunnel
			break
		}
	}

	// Placeholder cert/key material; in production these come from pkg/pki.
	cfg.CA = "-----BEGIN CERTIFICATE-----\n<ca-placeholder>\n-----END CERTIFICATE-----\n"
	cfg.ClientCert = "-----BEGIN CERTIFICATE-----\n<client-cert-placeholder>\n-----END CERTIFICATE-----\n"
	cfg.ClientKey = "-----BEGIN PRIVATE KEY-----\n<client-key-placeholder>\n-----END PRIVATE KEY-----\n"

	return cfg, nil
}

// GenerateSecret returns a random base64 secret suitable for shared secrets.
func GenerateSecret(n int) (string, error) {
	if n <= 0 {
		n = 32
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ---- Validation ----

// Validate checks the Portal fields.
func (p *Portal) Validate() error {
	if p.ID == "" {
		return errors.New("id required")
	}
	if p.ListenIP == "" {
		return errors.New("listen_ip required")
	}
	if net.ParseIP(p.ListenIP) == nil {
		return errors.New("listen_ip must be an IP address")
	}
	if p.ListenPort == 0 {
		return errors.New("listen_port required")
	}
	switch p.AuthMethod {
	case AuthMethodLocal, AuthMethodLDAP, AuthMethodRADIUS:
	default:
		return errors.New("invalid auth_method")
	}
	return nil
}

// Validate checks the Tunnel fields.
func (t *Tunnel) Validate() error {
	if t.ID == "" {
		return errors.New("id required")
	}
	if _, _, err := net.ParseCIDR(t.TunnelSubnet); err != nil {
		return errors.New("tunnel_subnet must be a CIDR")
	}
	switch t.AuthMethod {
	case AuthMethodLocal, AuthMethodLDAP, AuthMethodRADIUS:
	default:
		return errors.New("invalid auth_method")
	}
	return nil
}

// Validate checks the AuthServerRef fields.
func (a *AuthServerRef) Validate() error {
	if a.ID == "" {
		return errors.New("id required")
	}
	switch a.Type {
	case "ldap", "radius":
	default:
		return errors.New("invalid auth server type")
	}
	if a.Host == "" {
		return errors.New("host required")
	}
	if a.Port == 0 {
		return errors.New("port required")
	}
	return nil
}
