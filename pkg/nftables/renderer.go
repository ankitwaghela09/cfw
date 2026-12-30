package nftables

import (
	"fmt"
	"net"
	"strings"

	"cfw/pkg/policy"
)

// ZoneInterface maps zone names to interface names
type ZoneInterface map[string][]string

// NATConfig defines NAT translation parameters
type NATConfig struct {
	// SNATPool is the address/pool to SNAT source addresses to.
	// Empty means masquerade to the outbound interface address.
	SNATPool string
	// DNATAddress is the address to DNAT destination to.
	DNATAddress string
	// DNATPort is the port to DNAT to (0 means keep original port).
	DNATPort uint16
}

// Renderer converts policies to nftables commands.
type Renderer struct {
	ZoneIF ZoneInterface
	NAT    NATConfig
	Table  string
}

// NewRenderer creates a renderer for the given zone-interface mapping.
func NewRenderer(zoneIF ZoneInterface) *Renderer {
	return &Renderer{
		ZoneIF: zoneIF,
		Table:  "cfw",
	}
}

// Commands returns the full set of nftables commands to apply the policy list.
func (r *Renderer) Commands(pl policy.PolicyList) []string {
	var cmds []string

	cmds = append(cmds, fmt.Sprintf("add table inet %s", r.Table))

	chains := []struct {
		name string
		def  string
	}{
		{"input", "type filter hook input priority 0; policy drop;"},
		{"forward", "type filter hook forward priority 0; policy drop;"},
		{"output", "type filter hook output priority 0; policy accept;"},
		{"prerouting", "type nat hook prerouting priority -100; policy accept;"},
		{"postrouting", "type nat hook postrouting priority 100; policy accept;"},
	}
	for _, c := range chains {
		cmds = append(cmds, fmt.Sprintf("add chain inet %s %s { %s }", r.Table, c.name, c.def))
	}

	for _, p := range pl {
		if !p.Enabled {
			continue
		}

		// Filter rule (accept/drop)
		if rule := r.renderFilterRule(p); rule != "" {
			chain := r.filterChain(p)
			cmds = append(cmds, fmt.Sprintf("add rule inet %s %s %s", r.Table, chain, rule))
		}

		// NAT rules
		if p.NATMode != policy.NATNone {
			if strings.Contains(string(p.NATMode), "dnat") {
				if rule := r.renderDNATRule(p); rule != "" {
					cmds = append(cmds, fmt.Sprintf("add rule inet %s prerouting %s", r.Table, rule))
				}
			}
			if strings.Contains(string(p.NATMode), "snat") {
				if rule := r.renderSNATRule(p); rule != "" {
					cmds = append(cmds, fmt.Sprintf("add rule inet %s postrouting %s", r.Table, rule))
				}
			}
		}
	}

	return cmds
}

// renderFilterRule renders the match portion + action for a policy filter rule.
func (r *Renderer) renderFilterRule(p *policy.Policy) string {
	var parts []string

	if len(p.SrcAddr) > 0 {
		parts = append(parts, addressExpr("saddr", p.SrcAddr))
	}
	if len(p.DstAddr) > 0 {
		parts = append(parts, addressExpr("daddr", p.DstAddr))
	}
	if len(p.Service) > 0 {
		parts = append(parts, serviceExpr(p.Service))
	}
	if p.SrcZone != "" {
		if expr := interfaceExpr("iifname", r.ZoneIF[p.SrcZone]); expr != "" {
			parts = append(parts, expr)
		}
	}
	if p.DstZone != "" {
		if expr := interfaceExpr("oifname", r.ZoneIF[p.DstZone]); expr != "" {
			parts = append(parts, expr)
		}
	}

	parts = append(parts, actionString(p.Action))
	if p.Log {
		parts = append(parts, "log")
	}

	return strings.Join(parts, " ")
}

func actionString(a policy.Action) string {
	switch a {
	case policy.ActionAccept:
		return "accept"
	case policy.ActionDeny:
		return "drop"
	default:
		return string(a)
	}
}

// renderDNATRule renders a prerouting DNAT rule.
func (r *Renderer) renderDNATRule(p *policy.Policy) string {
	if r.NAT.DNATAddress == "" {
		return ""
	}
	var parts []string
	if len(p.DstAddr) > 0 {
		parts = append(parts, addressExpr("daddr", p.DstAddr))
	}
	if len(p.Service) > 0 {
		parts = append(parts, serviceExpr(p.Service))
	}
	if p.SrcZone != "" {
		if expr := interfaceExpr("iifname", r.ZoneIF[p.SrcZone]); expr != "" {
			parts = append(parts, expr)
		}
	}
	target := r.NAT.DNATAddress
	if r.NAT.DNATPort > 0 {
		target = fmt.Sprintf("%s:%d", target, r.NAT.DNATPort)
	}
	parts = append(parts, fmt.Sprintf("dnat to %s", target))
	return strings.Join(parts, " ")
}

// renderSNATRule renders a postrouting SNAT rule.
func (r *Renderer) renderSNATRule(p *policy.Policy) string {
	var parts []string
	if len(p.SrcAddr) > 0 {
		parts = append(parts, addressExpr("saddr", p.SrcAddr))
	}
	if len(p.DstAddr) > 0 {
		parts = append(parts, addressExpr("daddr", p.DstAddr))
	}
	if len(p.Service) > 0 {
		parts = append(parts, serviceExpr(p.Service))
	}
	if p.DstZone != "" {
		if expr := interfaceExpr("oifname", r.ZoneIF[p.DstZone]); expr != "" {
			parts = append(parts, expr)
		}
	}
	if r.NAT.SNATPool != "" {
		parts = append(parts, fmt.Sprintf("snat to %s", r.NAT.SNATPool))
	} else {
		parts = append(parts, "masquerade")
	}
	return strings.Join(parts, " ")
}

// filterChain returns the nftables chain for a policy's filter rule.
func (r *Renderer) filterChain(p *policy.Policy) string {
	hasSrc := p.SrcZone != ""
	hasDst := p.DstZone != ""
	switch {
	case hasSrc && hasDst && p.SrcZone != p.DstZone:
		return "forward"
	case hasSrc && !hasDst:
		return "input"
	case !hasSrc && hasDst:
		return "output"
	default:
		return "forward"
	}
}

// addressExpr renders an nftables address match expression.
func addressExpr(prefix string, addrs []*policy.Address) string {
	if len(addrs) == 0 {
		return ""
	}
	var parts []string
	for _, a := range addrs {
		switch a.Type {
		case policy.AddressGroup:
			sub := addressExpr(prefix, a.Members)
			if sub != "" {
				parts = append(parts, fmt.Sprintf("(%s)", sub))
			}
		default:
			ip := net.ParseIP(a.Value)
			if ip != nil && ip.To4() == nil {
				prefix = "ip6 " + prefix
			} else {
				prefix = "ip " + prefix
			}
			parts = append(parts, fmt.Sprintf("%s %s", prefix, a.Value))
		}
	}
	return strings.Join(parts, " or ")
}

// serviceExpr renders an nftables service match expression.
func serviceExpr(services []*policy.Service) string {
	if len(services) == 0 {
		return ""
	}
	var parts []string
	for _, s := range services {
		if s.Group {
			sub := serviceExpr(s.Members)
			if sub != "" {
				parts = append(parts, fmt.Sprintf("(%s)", sub))
			}
			continue
		}
		var exprs []string
		if s.Protocol != policy.ProtocolAny {
			exprs = append(exprs, string(s.Protocol))
		}
		if len(s.PortRanges) > 0 {
			var portParts []string
			for _, pr := range s.PortRanges {
				if pr.Start == pr.End {
					portParts = append(portParts, fmt.Sprintf("dport %d", pr.Start))
				} else {
					portParts = append(portParts, fmt.Sprintf("dport %d-%d", pr.Start, pr.End))
				}
			}
			exprs = append(exprs, strings.Join(portParts, " or "))
		}
		parts = append(parts, strings.Join(exprs, " "))
	}
	return strings.Join(parts, " or ")
}

// interfaceExpr renders an nftables interface match expression.
func interfaceExpr(prefix string, ifaces []string) string {
	if len(ifaces) == 0 {
		return ""
	}
	var parts []string
	for _, iface := range ifaces {
		parts = append(parts, fmt.Sprintf("%s \"%s\"", prefix, iface))
	}
	return strings.Join(parts, " or ")
}
