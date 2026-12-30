package nat

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
)

// NATType is the kind of NAT object.
type NATType string

const (
	// NATTypeVirtualIP is port forwarding: external IP:port → internal IP:port (DNAT).
	NATTypeVirtualIP NATType = "virtual_ip"
	// NATTypeOneToOne is one public IP ↔ one private IP (DNAT + SNAT).
	NATTypeOneToOne NATType = "one_to_one"
	// NATTypePool is a pool of addresses for SNAT overload.
	NATTypePool NATType = "pool"
	// NATTypeCentral is a central NAT policy rule (match → NAT action).
	NATTypeCentral NATType = "central"
)

// NATAction is the NAT action taken by a central rule.
type NATAction string

const (
	NATSNAT     NATAction = "snat"
	NATDNAT     NATAction = "dnat"
	NATSNATDNAT NATAction = "snat_dnat"
)

// ErrNotFound is returned when a NAT object ID does not exist.
var ErrNotFound = errors.New("nat object not found")

// ErrDuplicate is returned when a NAT object ID already exists.
var ErrDuplicate = errors.New("nat object already exists")

// ErrInvalid is returned when a NAT object fails validation.
var ErrInvalid = errors.New("invalid nat object")

// VirtualIP is a port-forwarding rule: external IP:port → internal IP:port.
type VirtualIP struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ExtIP      string `json:"ext_ip"`
	ExtPort    uint16 `json:"ext_port"`
	MappedIP   string `json:"mapped_ip"`
	MappedPort uint16 `json:"mapped_port"`
	Protocol   string `json:"protocol"` // tcp, udp, any
	Enabled    bool   `json:"enabled"`
}

// Validate checks the VirtualIP fields.
func (v *VirtualIP) Validate() error {
	if v.ID == "" {
		return errors.New("id required")
	}
	if net.ParseIP(v.ExtIP) == nil {
		return fmt.Errorf("invalid ext_ip %q", v.ExtIP)
	}
	if net.ParseIP(v.MappedIP) == nil {
		return fmt.Errorf("invalid mapped_ip %q", v.MappedIP)
	}
	if v.ExtPort == 0 {
		return errors.New("ext_port required")
	}
	if v.MappedPort == 0 {
		return errors.New("mapped_port required")
	}
	switch v.Protocol {
	case "tcp", "udp", "any", "":
	default:
		return fmt.Errorf("invalid protocol %q", v.Protocol)
	}
	return nil
}

// NAT1to1 is a one-to-one mapping: public IP ↔ private IP.
type NAT1to1 struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PublicIP  string `json:"public_ip"`
	PrivateIP string `json:"private_ip"`
	Enabled   bool   `json:"enabled"`
}

// Validate checks the NAT1to1 fields.
func (n *NAT1to1) Validate() error {
	if n.ID == "" {
		return errors.New("id required")
	}
	if net.ParseIP(n.PublicIP) == nil {
		return fmt.Errorf("invalid public_ip %q", n.PublicIP)
	}
	if net.ParseIP(n.PrivateIP) == nil {
		return fmt.Errorf("invalid private_ip %q", n.PrivateIP)
	}
	return nil
}

// NATPool is a pool of addresses used for SNAT overload.
type NATPool struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"` // single IP or range like 1.2.3.4-1.2.3.10
	Enabled bool   `json:"enabled"`
}

// Validate checks the NATPool fields.
func (p *NATPool) Validate() error {
	if p.ID == "" {
		return errors.New("id required")
	}
	// Allow single IP or range.
	parts := strings.Split(p.Address, "-")
	if len(parts) == 1 {
		if net.ParseIP(strings.TrimSpace(p.Address)) == nil {
			return fmt.Errorf("invalid address %q", p.Address)
		}
	} else if len(parts) == 2 {
		if net.ParseIP(strings.TrimSpace(parts[0])) == nil || net.ParseIP(strings.TrimSpace(parts[1])) == nil {
			return fmt.Errorf("invalid address range %q", p.Address)
		}
	} else {
		return fmt.Errorf("invalid address %q", p.Address)
	}
	return nil
}

// CentralRule is a central NAT policy rule: match → NAT action.
type CentralRule struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	SrcZone      string   `json:"src_zone"`
	DstZone      string   `json:"dst_zone"`
	SrcAddr      []string `json:"src_addr"`      // CIDRs
	DstAddr      []string `json:"dst_addr"`      // CIDRs
	Service      []string `json:"service"`       // "tcp/80" or "any"
	NATAction    NATAction `json:"nat_action"`   // snat, dnat, snat_dnat
	SNATPool     string   `json:"snat_pool"`     // pool ID or address
	DNATAddress  string   `json:"dnat_address"`  // target IP
	DNATPort     uint16   `json:"dnat_port"`     // target port
	Enabled      bool     `json:"enabled"`
}

// Validate checks the CentralRule fields.
func (c *CentralRule) Validate() error {
	if c.ID == "" {
		return errors.New("id required")
	}
	if c.NATAction != NATSNAT && c.NATAction != NATDNAT && c.NATAction != NATSNATDNAT {
		return fmt.Errorf("invalid nat_action %q", c.NATAction)
	}
	if (c.NATAction == NATDNAT || c.NATAction == NATSNATDNAT) && c.DNATAddress == "" {
		return errors.New("dnat_address required for dnat/snat_dnat")
	}
	if (c.NATAction == NATSNAT || c.NATAction == NATSNATDNAT) && c.SNATPool == "" {
		return errors.New("snat_pool required for snat/snat_dnat")
	}
	return nil
}

// NATManager holds all NAT objects and can render them to nftables commands.
type NATManager struct {
	mu      sync.RWMutex
	vips    map[string]*VirtualIP
	one2one map[string]*NAT1to1
	pools   map[string]*NATPool
	central map[string]*CentralRule
}

// NewNATManager creates an empty NAT manager.
func NewNATManager() *NATManager {
	return &NATManager{
		vips:    make(map[string]*VirtualIP),
		one2one: make(map[string]*NAT1to1),
		pools:   make(map[string]*NATPool),
		central: make(map[string]*CentralRule),
	}
}

// ---- VirtualIP CRUD ----

// AddVirtualIP adds a port-forwarding VIP. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (m *NATManager) AddVirtualIP(v *VirtualIP) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := v.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.vips[v.ID]; exists {
		return ErrDuplicate
	}
	m.vips[v.ID] = v
	return nil
}

// RemoveVirtualIP removes a VIP by ID. Returns ErrNotFound if missing.
func (m *NATManager) RemoveVirtualIP(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.vips[id]; !exists {
		return ErrNotFound
	}
	delete(m.vips, id)
	return nil
}

// EnableVirtualIP enables or disables a VIP. Returns ErrNotFound if missing.
func (m *NATManager) EnableVirtualIP(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, exists := m.vips[id]
	if !exists {
		return ErrNotFound
	}
	v.Enabled = enabled
	return nil
}

// GetVirtualIP returns a VIP by ID. Returns (nil, false) if missing.
func (m *NATManager) GetVirtualIP(id string) (*VirtualIP, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	v, exists := m.vips[id]
	return v, exists
}

// ListVirtualIPs returns all VIPs sorted by ID.
func (m *NATManager) ListVirtualIPs() []*VirtualIP {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*VirtualIP, 0, len(m.vips))
	for _, v := range m.vips {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountVirtualIPs returns the number of VIPs.
func (m *NATManager) CountVirtualIPs() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.vips)
}

// ---- NAT1to1 CRUD ----

// AddNAT1toOne adds a 1:1 NAT mapping.
func (m *NATManager) AddNAT1toOne(n *NAT1to1) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := n.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.one2one[n.ID]; exists {
		return ErrDuplicate
	}
	m.one2one[n.ID] = n
	return nil
}

// RemoveNAT1toOne removes a 1:1 mapping by ID.
func (m *NATManager) RemoveNAT1toOne(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.one2one[id]; !exists {
		return ErrNotFound
	}
	delete(m.one2one, id)
	return nil
}

// EnableNAT1toOne enables or disables a 1:1 mapping.
func (m *NATManager) EnableNAT1toOne(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	n, exists := m.one2one[id]
	if !exists {
		return ErrNotFound
	}
	n.Enabled = enabled
	return nil
}

// GetNAT1toOne returns a 1:1 mapping by ID.
func (m *NATManager) GetNAT1toOne(id string) (*NAT1to1, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	n, exists := m.one2one[id]
	return n, exists
}

// ListNAT1toOne returns all 1:1 mappings sorted by ID.
func (m *NATManager) ListNAT1toOne() []*NAT1to1 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*NAT1to1, 0, len(m.one2one))
	for _, n := range m.one2one {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountNAT1toOne returns the number of 1:1 mappings.
func (m *NATManager) CountNAT1toOne() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.one2one)
}

// ---- NATPool CRUD ----

// AddNATPool adds a SNAT address pool.
func (m *NATManager) AddNATPool(p *NATPool) error {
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

// RemoveNATPool removes a pool by ID.
func (m *NATManager) RemoveNATPool(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.pools[id]; !exists {
		return ErrNotFound
	}
	delete(m.pools, id)
	return nil
}

// EnableNATPool enables or disables a pool.
func (m *NATManager) EnableNATPool(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, exists := m.pools[id]
	if !exists {
		return ErrNotFound
	}
	p.Enabled = enabled
	return nil
}

// GetNATPool returns a pool by ID.
func (m *NATManager) GetNATPool(id string) (*NATPool, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p, exists := m.pools[id]
	return p, exists
}

// ListNATPools returns all pools sorted by ID.
func (m *NATManager) ListNATPools() []*NATPool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*NATPool, 0, len(m.pools))
	for _, p := range m.pools {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountNATPools returns the number of pools.
func (m *NATManager) CountNATPools() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pools)
}

// ---- CentralRule CRUD ----

// AddCentralRule adds a central NAT policy rule.
func (m *NATManager) AddCentralRule(c *CentralRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := c.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.central[c.ID]; exists {
		return ErrDuplicate
	}
	m.central[c.ID] = c
	return nil
}

// RemoveCentralRule removes a central rule by ID.
func (m *NATManager) RemoveCentralRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.central[id]; !exists {
		return ErrNotFound
	}
	delete(m.central, id)
	return nil
}

// EnableCentralRule enables or disables a central rule.
func (m *NATManager) EnableCentralRule(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, exists := m.central[id]
	if !exists {
		return ErrNotFound
	}
	c.Enabled = enabled
	return nil
}

// GetCentralRule returns a central rule by ID.
func (m *NATManager) GetCentralRule(id string) (*CentralRule, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	c, exists := m.central[id]
	return c, exists
}

// ListCentralRules returns all central rules sorted by ID.
func (m *NATManager) ListCentralRules() []*CentralRule {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*CentralRule, 0, len(m.central))
	for _, c := range m.central {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountCentralRules returns the number of central rules.
func (m *NATManager) CountCentralRules() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.central)
}

// ---- Rendering ----

const defaultTable = "cfw"

// zoneIF maps zone names to interface names (same shape as nftables.ZoneInterface).
type zoneIF map[string][]string

// interfaceExpr renders an nftables interface match expression for the given zone.
func interfaceExpr(prefix string, zones zoneIF, zone string) string {
	if zone == "" {
		return ""
	}
	ifaces, ok := zones[zone]
	if !ok || len(ifaces) == 0 {
		return ""
	}
	var parts []string
	for _, iface := range ifaces {
		parts = append(parts, fmt.Sprintf("%s \"%s\"", prefix, iface))
	}
	return strings.Join(parts, " or ")
}

// addrExpr renders an nftables address match expression for a list of CIDRs.
func addrExpr(prefix string, addrs []string) string {
	if len(addrs) == 0 {
		return ""
	}
	var parts []string
	for _, a := range addrs {
		parts = append(parts, fmt.Sprintf("%s %s", prefix, a))
	}
	return strings.Join(parts, " or ")
}

// serviceExpr renders an nftables service match expression for a list of "tcp/80" or "any".
func serviceExpr(services []string) string {
	if len(services) == 0 {
		return ""
	}
	var parts []string
	for _, s := range services {
		if s == "any" || s == "" {
			continue
		}
		kv := strings.SplitN(s, "/", 2)
		proto := kv[0]
		port := ""
		if len(kv) == 2 {
			port = fmt.Sprintf("dport %s", kv[1])
		}
		if port != "" {
			parts = append(parts, fmt.Sprintf("%s %s", proto, port))
		} else {
			parts = append(parts, proto)
		}
	}
	return strings.Join(parts, " or ")
}

// NATRender holds rendering configuration for the NAT manager.
type NATRender struct {
	// Table is the nftables table name.
	Table string
	// ZoneIF maps zone names to interface names.
	ZoneIF zoneIF
}

// Render produces full nftables commands for all enabled NAT objects.
// VIPs render as prerouting DNAT rules; 1:1 renders as prerouting DNAT +
// postrouting SNAT; central rules render as match-based NAT rules.
// Commands are ready to execute with `nft -f` or via the nftables renderer.
func (m *NATManager) Render(r NATRender) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	table := r.Table
	if table == "" {
		table = defaultTable
	}
	zones := r.ZoneIF
	if zones == nil {
		zones = make(zoneIF)
	}

	var cmds []string

	// VIPs: prerouting DNAT (external IP:port → internal IP:port).
	for _, v := range m.vips {
		if !v.Enabled {
			continue
		}
		cmds = append(cmds, m.renderVIP(table, v)...)
	}

	// 1:1: prerouting DNAT + postrouting SNAT.
	for _, n := range m.one2one {
		if !n.Enabled {
			continue
		}
		cmds = append(cmds, m.renderNAT1toOne(table, n)...)
	}

	// Central rules: match-based NAT.
	for _, c := range m.central {
		if !c.Enabled {
			continue
		}
		cmds = append(cmds, m.renderCentralRule(table, c, zones)...)
	}

	return cmds
}

func ruleCmd(table, chain, match string) string {
	if match == "" {
		return fmt.Sprintf("add rule inet %s %s", table, chain)
	}
	return fmt.Sprintf("add rule inet %s %s %s", table, chain, match)
}

func (m *NATManager) renderVIP(table string, v *VirtualIP) []string {
	var parts []string
	parts = append(parts, fmt.Sprintf("daddr %s", v.ExtIP))
	proto := v.Protocol
	if proto == "" {
		proto = "tcp"
	}
	if v.ExtPort > 0 {
		parts = append(parts, fmt.Sprintf("%s dport %d", proto, v.ExtPort))
	}
	target := v.MappedIP
	if v.MappedPort > 0 {
		target = fmt.Sprintf("%s:%d", target, v.MappedPort)
	}
	parts = append(parts, fmt.Sprintf("dnat to %s", target))
	return []string{ruleCmd(table, "prerouting", strings.Join(parts, " "))}
}

func (m *NATManager) renderNAT1toOne(table string, n *NAT1to1) []string {
	var cmds []string
	// prerouting DNAT: public IP → private IP
	dnatParts := []string{fmt.Sprintf("daddr %s", n.PublicIP), fmt.Sprintf("dnat to %s", n.PrivateIP)}
	cmds = append(cmds, ruleCmd(table, "prerouting", strings.Join(dnatParts, " ")))
	// postrouting SNAT: private IP → public IP
	snatParts := []string{fmt.Sprintf("saddr %s", n.PrivateIP), fmt.Sprintf("snat to %s", n.PublicIP)}
	cmds = append(cmds, ruleCmd(table, "postrouting", strings.Join(snatParts, " ")))
	return cmds
}

func (m *NATManager) renderCentralRule(table string, c *CentralRule, zoneIF zoneIF) []string {
	var cmds []string
	var parts []string

	if iif := interfaceExpr("iifname", zoneIF, c.SrcZone); iif != "" {
		parts = append(parts, iif)
	}
	if oif := interfaceExpr("oifname", zoneIF, c.DstZone); oif != "" {
		parts = append(parts, oif)
	}
	if a := addrExpr("saddr", c.SrcAddr); a != "" {
		parts = append(parts, a)
	}
	if a := addrExpr("daddr", c.DstAddr); a != "" {
		parts = append(parts, a)
	}
	if s := serviceExpr(c.Service); s != "" {
		parts = append(parts, s)
	}

	match := strings.Join(parts, " ")
	if c.NATAction == NATDNAT || c.NATAction == NATSNATDNAT {
		target := c.DNATAddress
		if c.DNATPort > 0 {
			target = fmt.Sprintf("%s:%d", target, c.DNATPort)
		}
		cmds = append(cmds, ruleCmd(table, "prerouting", match+" dnat to "+target))
	}
	if c.NATAction == NATSNAT || c.NATAction == NATSNATDNAT {
		cmds = append(cmds, ruleCmd(table, "postrouting", match+" snat to "+c.SNATPool))
	}

	return cmds
}
