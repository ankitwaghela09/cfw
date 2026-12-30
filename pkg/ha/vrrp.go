package ha

import (
	"fmt"
	"strings"
)

// VRRPConfig is the keepalived configuration for VRRP failover.
type VRRPConfig struct {
	VRouter   int    // VRRP router ID
	VIP       string // shared virtual IP
	Interface string // interface VIP is bound to
	Priority  int    // this peer's VRRP priority
	State     State  // initial state (master/backup)
	AuthPass  string // VRRP authentication password
}

// keepalivedConf renders a keepalived.conf snippet for this peer.
func (c *VRRPConfig) keepalivedConf() string {
	var b strings.Builder
	b.WriteString("vrrp_instance VI_1 {\n")
	b.WriteString(fmt.Sprintf("    state %s\n", strings.ToUpper(string(c.State))))
	b.WriteString(fmt.Sprintf("    interface %s\n", c.Interface))
	b.WriteString(fmt.Sprintf("    virtual_router_id %d\n", c.VRouter))
	b.WriteString(fmt.Sprintf("    priority %d\n", c.Priority))
	b.WriteString(fmt.Sprintf("    virtual_ipaddress {\n        %s\n    }\n", c.VIP))
	b.WriteString(fmt.Sprintf("    authentication {\n        auth_type PASS\n        auth_pass %s\n    }\n", c.AuthPass))
	b.WriteString("}\n")
	return b.String()
}

// Validate checks the VRRP config fields.
func (c *VRRPConfig) Validate() error {
	if c.VRouter < 1 || c.VRouter > 255 {
		return fmt.Errorf("invalid virtual_router_id %d (1-255)", c.VRouter)
	}
	if c.VIP == "" {
		return fmt.Errorf("virtual_ipaddress is required")
	}
	if c.Interface == "" {
		return fmt.Errorf("interface is required")
	}
	if c.Priority < 1 || c.Priority > 255 {
		return fmt.Errorf("invalid priority %d (1-255)", c.Priority)
	}
	if c.State != StateMaster && c.State != StateBackup {
		return fmt.Errorf("invalid state %q (master|backup)", c.State)
	}
	return nil
}

// VRRPForPeer builds a VRRPConfig for the given peer in the pair.
func VRRPForPeer(p *Peer, iface string, authPass string) *VRRPConfig {
	state := StateBackup
	if p.Role == RoleActive {
		state = StateMaster
	}
	return &VRRPConfig{
		VRouter:   0, // filled in by caller from Pair.VRouter
		VIP:       p.VIP,
		Interface: iface,
		Priority:  p.Priority,
		State:     state,
		AuthPass:  authPass,
	}
}
