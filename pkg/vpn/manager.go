package vpn

import (
	"fmt"
	"time"
)

// Manager coordinates VPN tunnel lifecycle and config rendering.
type Manager struct {
	store TunnelStore
	ipsec *IPsecRenderer
	wg    *WireGuardRenderer
}

// NewManager creates a VPN manager.
func NewManager(store TunnelStore) *Manager {
	return &Manager{
		store: store,
		ipsec: NewIPsecRenderer(),
		wg:    NewWireGuardRenderer(),
	}
}

// ListTunnels returns all tunnels.
func (m *Manager) ListTunnels() TunnelList {
	return m.store.Tunnels()
}

// GetTunnel returns a tunnel by ID.
func (m *Manager) GetTunnel(id string) (*Tunnel, bool) {
	return m.store.GetTunnel(id)
}

// CreateTunnel adds a new tunnel after validation.
func (m *Manager) CreateTunnel(t *Tunnel) error {
	if err := t.Validate(); err != nil {
		return err
	}
	return m.store.CreateTunnel(t)
}

// UpdateTunnel replaces an existing tunnel after validation.
func (m *Manager) UpdateTunnel(id string, t *Tunnel) error {
	if err := t.Validate(); err != nil {
		return err
	}
	return m.store.UpdateTunnel(id, t)
}

// DeleteTunnel removes a tunnel by ID.
func (m *Manager) DeleteTunnel(id string) error {
	return m.store.DeleteTunnel(id)
}

// SetStatus updates a tunnel's operational status and timestamps.
func (m *Manager) SetStatus(id string, status Status, err error) error {
	t, ok := m.store.GetTunnel(id)
	if !ok {
		return fmt.Errorf("tunnel %q not found", id)
	}
	now := time.Now()
	t.Status = status
	t.Error = ""
	if err != nil {
		t.Error = err.Error()
	}
	switch status {
	case StatusUp:
		t.LastUp = &now
	case StatusDown:
		t.LastDown = &now
	}
	return m.store.UpdateTunnel(id, t)
}

// RenderIPsec renders strongswan configuration for all IPsec tunnels.
func (m *Manager) RenderIPsec() (string, error) {
	var out string
	for _, t := range m.store.Tunnels() {
		if t.Type != TypeIPsec || !t.Enabled {
			continue
		}
		ipsec, err := m.ipsec.Render(t)
		if err != nil {
			return "", err
		}
		out += ipsec + "\n"
	}
	return out, nil
}

// RenderWireGuard renders WireGuard configuration for all WireGuard tunnels.
func (m *Manager) RenderWireGuard() (string, error) {
	var out string
	for _, t := range m.store.Tunnels() {
		if t.Type != TypeWireGuard || !t.Enabled {
			continue
		}
		wg, err := m.wg.Render(t)
		if err != nil {
			return "", err
		}
		out += wg + "\n"
	}
	return out, nil
}

// IPsecRenderer renders IPsec tunnels to strongswan config.
type IPsecRenderer struct{}

// NewIPsecRenderer creates an IPsec renderer.
func NewIPsecRenderer() *IPsecRenderer {
	return &IPsecRenderer{}
}

// Render renders a tunnel's IPsec config to strongswan format.
func (r *IPsecRenderer) Render(t *Tunnel) (string, error) {
	if t.IPsec == nil {
		return "", fmt.Errorf("tunnel %s has no IPsec config", t.ID)
	}
	if err := t.IPsec.Validate(); err != nil {
		return "", fmt.Errorf("invalid IPsec config for tunnel %s: %w", t.ID, err)
	}
	var local, remote string
	if len(t.LocalSubnets) > 0 {
		local = t.LocalSubnets[0]
	}
	if len(t.RemoteSubnets) > 0 {
		remote = t.RemoteSubnets[0]
	}
	conn := t.IPsec.strongswanConn(t.ID)
	secret := t.IPsec.strongswanSecret(local, remote)
	return conn + "\n" + secret, nil
}

// WireGuardRenderer renders WireGuard tunnels to wg.conf.
type WireGuardRenderer struct{}

// NewWireGuardRenderer creates a WireGuard renderer.
func NewWireGuardRenderer() *WireGuardRenderer {
	return &WireGuardRenderer{}
}

// Render renders a tunnel's WireGuard config to wg.conf format.
func (r *WireGuardRenderer) Render(t *Tunnel) (string, error) {
	if t.WireGuard == nil {
		return "", fmt.Errorf("tunnel %s has no WireGuard config", t.ID)
	}
	if err := t.WireGuard.Validate(); err != nil {
		return "", fmt.Errorf("invalid WireGuard config for tunnel %s: %w", t.ID, err)
	}
	return t.WireGuard.TunnelConf(), nil
}
