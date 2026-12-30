package nftables

import (
	"strings"
	"testing"

	"cfw/pkg/policy"
)

func TestRendererBasicAcceptRule(t *testing.T) {
	r := NewRenderer(map[string][]string{
		"LAN": {"eth0"},
		"WAN": {"eth1"},
	})
	pl := policy.PolicyList{
		{
			ID:       "1",
			Name:     "allow-http",
			SrcZone:  "LAN",
			DstZone:  "WAN",
			SrcAddr:  []*policy.Address{policy.InlineCIDR("10.0.0.0/24")},
			DstAddr:  []*policy.Address{policy.InlineCIDR("192.168.0.0/24")},
			Service:  []*policy.Service{policy.InlineTCP(80)},
			Action:   policy.ActionAccept,
			Enabled:  true,
			NATMode:  policy.NATNone,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")

	if !strings.Contains(joined, "add table inet cfw") {
		t.Fatalf("expected table definition, got:\n%s", joined)
	}
	if !strings.Contains(joined, "add chain inet cfw forward") {
		t.Fatalf("expected forward chain, got:\n%s", joined)
	}
	// Find the rule line
	var ruleLine string
	for _, line := range cmds {
		if strings.HasPrefix(line, "add rule inet cfw forward ") {
			ruleLine = line
			break
		}
	}
	if ruleLine == "" {
		t.Fatalf("expected forward rule, got:\n%s", joined)
	}
	if !strings.Contains(ruleLine, "ip saddr 10.0.0.0/24") {
		t.Fatalf("expected source address match, got: %s", ruleLine)
	}
	if !strings.Contains(ruleLine, "ip daddr 192.168.0.0/24") {
		t.Fatalf("expected destination address match, got: %s", ruleLine)
	}
	if !strings.Contains(ruleLine, "tcp dport 80") {
		t.Fatalf("expected tcp dport 80, got: %s", ruleLine)
	}
	if !strings.Contains(ruleLine, "iifname \"eth0\"") {
		t.Fatalf("expected src zone interface match, got: %s", ruleLine)
	}
	if !strings.Contains(ruleLine, "oifname \"eth1\"") {
		t.Fatalf("expected dst zone interface match, got: %s", ruleLine)
	}
	if !strings.Contains(ruleLine, "accept") {
		t.Fatalf("expected accept action, got: %s", ruleLine)
	}
}

func TestRendererDisabledPolicySkipped(t *testing.T) {
	r := NewRenderer(map[string][]string{"LAN": {"eth0"}})
	pl := policy.PolicyList{
		{
			ID:      "1",
			Name:    "disabled",
			Enabled: false,
			Action:  policy.ActionAccept,
		},
	}
	cmds := r.Commands(pl)
	for _, line := range cmds {
		if strings.Contains(line, "add rule") {
			t.Fatalf("expected no rules for disabled policy, got: %s", line)
		}
	}
}

func TestRendererDropAction(t *testing.T) {
	r := NewRenderer(map[string][]string{"WAN": {"eth1"}})
	pl := policy.PolicyList{
		{
			ID:       "1",
			SrcZone:  "WAN",
			SrcAddr:  []*policy.Address{policy.InlineCIDR("1.2.3.4/32")},
			Action:   policy.ActionDeny,
			Enabled:  true,
			NATMode:  policy.NATNone,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")
	var ruleLine string
	for _, line := range cmds {
		if strings.HasPrefix(line, "add rule inet cfw input ") {
			ruleLine = line
			break
		}
	}
	if ruleLine == "" {
		t.Fatalf("expected input rule for WAN source zone, got:\n%s", joined)
	}
	if !strings.Contains(ruleLine, "drop") {
		t.Fatalf("expected drop action, got: %s", ruleLine)
	}
}

func TestRendererLogFlag(t *testing.T) {
	r := NewRenderer(map[string][]string{"LAN": {"eth0"}})
	pl := policy.PolicyList{
		{
			ID:       "1",
			SrcZone:  "LAN",
			Action:   policy.ActionAccept,
			Log:      true,
			Enabled:  true,
			NATMode:  policy.NATNone,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "log") {
		t.Fatalf("expected log in rule, got:\n%s", joined)
	}
}

func TestRendererNAT(t *testing.T) {
	r := NewRenderer(map[string][]string{"LAN": {"eth0"}, "WAN": {"eth1"}})
	r.NAT.SNATPool = "1.2.3.4"
	r.NAT.DNATAddress = "10.0.0.50"
	r.NAT.DNATPort = 8080
	pl := policy.PolicyList{
		{
			ID:       "1",
			SrcZone:  "LAN",
			DstZone:  "WAN",
			SrcAddr:  []*policy.Address{policy.InlineCIDR("10.0.0.0/24")},
			DstAddr:  []*policy.Address{policy.InlineCIDR("192.168.0.0/24")},
			Service:  []*policy.Service{policy.InlineTCP(80)},
			Action:   policy.ActionAccept,
			Enabled:  true,
			NATMode:  policy.NATSNATDNAT,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")

	var postroutingRule string
	var preroutingRule string
	for _, line := range cmds {
		if strings.HasPrefix(line, "add rule inet cfw postrouting ") {
			postroutingRule = line
		}
		if strings.HasPrefix(line, "add rule inet cfw prerouting ") {
			preroutingRule = line
		}
	}
	if postroutingRule == "" {
		t.Fatalf("expected postrouting SNAT rule, got:\n%s", joined)
	}
	if !strings.Contains(postroutingRule, "snat to 1.2.3.4") {
		t.Fatalf("expected SNAT pool, got: %s", postroutingRule)
	}
	if !strings.Contains(postroutingRule, "oifname \"eth1\"") {
		t.Fatalf("expected dst zone outbound interface in SNAT rule, got: %s", postroutingRule)
	}
	if preroutingRule == "" {
		t.Fatalf("expected prerouting DNAT rule, got:\n%s", joined)
	}
	if !strings.Contains(preroutingRule, "dnat to 10.0.0.50:8080") {
		t.Fatalf("expected DNAT target, got: %s", preroutingRule)
	}
}

func TestRendererMasqueradeWhenNoSNATPool(t *testing.T) {
	r := NewRenderer(map[string][]string{"LAN": {"eth0"}, "WAN": {"eth1"}})
	pl := policy.PolicyList{
		{
			ID:       "1",
			SrcZone:  "LAN",
			DstZone:  "WAN",
			SrcAddr:  []*policy.Address{policy.InlineCIDR("10.0.0.0/24")},
			Action:   policy.ActionAccept,
			Enabled:  true,
			NATMode:  policy.NATSNAT,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "masquerade") {
		t.Fatalf("expected masquerade when no SNAT pool, got:\n%s", joined)
	}
}

func TestRendererAddressGroup(t *testing.T) {
	r := NewRenderer(map[string][]string{"LAN": {"eth0"}})
	group := policy.Group("trusted",
		policy.InlineCIDR("10.0.0.0/24"),
		policy.InlineCIDR("10.0.1.0/24"),
	)
	pl := policy.PolicyList{
		{
			ID:       "1",
			SrcAddr:  []*policy.Address{group},
			Action:   policy.ActionAccept,
			Enabled:  true,
			NATMode:  policy.NATNone,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "10.0.0.0/24") || !strings.Contains(joined, "10.0.1.0/24") {
		t.Fatalf("expected both group member addresses, got:\n%s", joined)
	}
}

func TestRendererServiceGroup(t *testing.T) {
	r := NewRenderer(map[string][]string{})
	group := policy.ServiceGroup("web",
		policy.InlineTCP(80),
		policy.InlineTCP(443),
	)
	pl := policy.PolicyList{
		{
			ID:       "1",
			Service:  []*policy.Service{group},
			Action:   policy.ActionAccept,
			Enabled:  true,
			NATMode:  policy.NATNone,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "tcp dport 80") || !strings.Contains(joined, "tcp dport 443") {
		t.Fatalf("expected both group member services, got:\n%s", joined)
	}
}

func TestRendererUDPService(t *testing.T) {
	r := NewRenderer(map[string][]string{})
	pl := policy.PolicyList{
		{
			ID:       "1",
			Service:  []*policy.Service{policy.InlineUDP(53)},
			Action:   policy.ActionAccept,
			Enabled:  true,
			NATMode:  policy.NATNone,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "udp dport 53") {
		t.Fatalf("expected udp dport 53, got:\n%s", joined)
	}
}

func TestRendererNoZonesDefaultsForward(t *testing.T) {
	r := NewRenderer(map[string][]string{})
	pl := policy.PolicyList{
		{
			ID:       "1",
			Action:   policy.ActionAccept,
			Enabled:  true,
			NATMode:  policy.NATNone,
		},
	}
	cmds := r.Commands(pl)
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "add rule inet cfw forward ") {
		t.Fatalf("expected forward chain for zone-less policy, got:\n%s", joined)
	}
}
