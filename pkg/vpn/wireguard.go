package vpn

import (
	"fmt"
	"strings"
)

// WireGuardConfig is the remote-access WireGuard tunnel configuration.
type WireGuardConfig struct {
	TunnelID      string `json:"tunnel_id"`
	PrivateKey    string `json:"private_key"`    // local WireGuard private key
	PublicKey     string `json:"public_key"`     // local WireGuard public key
	ListenPort    uint16 `json:"listen_port"`    // local listen port
	PeerPublicKey string `json:"peer_public_key"` // remote peer public key
	PeerAllowedIPs string `json:"peer_allowed_ips"` // peer allowed IPs (CIDR)
	PeerEndpoint  string `json:"peer_endpoint,omitempty"` // remote endpoint host:port
	PersistentKeepalive uint16 `json:"persistent_keepalive,omitempty"` // seconds
}

// Validate checks WireGuard configuration fields.
func (c *WireGuardConfig) Validate() error {
	if c.TunnelID == "" {
		return fmt.Errorf("tunnel_id is required")
	}
	if c.PrivateKey == "" {
		return fmt.Errorf("private_key is required")
	}
	if c.PublicKey == "" {
		return fmt.Errorf("public_key is required")
	}
	if c.ListenPort == 0 {
		c.ListenPort = 51820
	}
	if c.PeerPublicKey == "" {
		return fmt.Errorf("peer_public_key is required")
	}
	if c.PeerAllowedIPs == "" {
		return fmt.Errorf("peer_allowed_ips is required")
	}
	return nil
}

// wgConf renders a WireGuard wg0.conf interface block.
func (c *WireGuardConfig) wgInterfaceConf() string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", c.PrivateKey))
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", c.ListenPort))
	return b.String()
}

// wgPeerConf renders a WireGuard peer block.
func (c *WireGuardConfig) wgPeerConf() string {
	var b strings.Builder
	b.WriteString("\n[Peer]\n")
	b.WriteString(fmt.Sprintf("PublicKey = %s\n", c.PeerPublicKey))
	b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", c.PeerAllowedIPs))
	if c.PeerEndpoint != "" {
		b.WriteString(fmt.Sprintf("Endpoint = %s\n", c.PeerEndpoint))
	}
	if c.PersistentKeepalive > 0 {
		b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", c.PersistentKeepalive))
	}
	return b.String()
}

// TunnelConf renders the full WireGuard config for this tunnel.
func (c *WireGuardConfig) TunnelConf() string {
	return c.wgInterfaceConf() + c.wgPeerConf()
}
