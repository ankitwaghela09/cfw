package nat

import (
	"strings"
	"testing"
)

func mustVIP(t *testing.T, id string) *VirtualIP {
	t.Helper()
	return &VirtualIP{
		ID:         id,
		Name:       id,
		ExtIP:      "203.0.113.10",
		ExtPort:    80,
		MappedIP:   "10.0.0.50",
		MappedPort: 8080,
		Protocol:   "tcp",
		Enabled:    true,
	}
}

func mustNAT1to1(t *testing.T, id string) *NAT1to1 {
	t.Helper()
	return &NAT1to1{
		ID:        id,
		Name:      id,
		PublicIP:  "203.0.113.10",
		PrivateIP: "10.0.0.50",
		Enabled:   true,
	}
}

func mustPool(t *testing.T, id string) *NATPool {
	t.Helper()
	return &NATPool{
		ID:      id,
		Name:    id,
		Address: "1.2.3.4-1.2.3.10",
		Enabled: true,
	}
}

func mustCentral(t *testing.T, id string) *CentralRule {
	t.Helper()
	return &CentralRule{
		ID:        id,
		Name:      id,
		SrcZone:   "LAN",
		DstZone:   "WAN",
		SrcAddr:   []string{"10.0.0.0/24"},
		DstAddr:   []string{"192.168.0.0/24"},
		Service:   []string{"tcp/80"},
		NATAction: NATSNAT,
		SNATPool:  "pool-1",
		Enabled:   true,
	}
}

func TestManagerAddGetRemoveVIP(t *testing.T) {
	m := NewNATManager()

	v := mustVIP(t, "vip-1")
	if err := m.AddVirtualIP(v); err != nil {
		t.Fatalf("add vip: %v", err)
	}
	if err := m.AddVirtualIP(v); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if m.CountVirtualIPs() != 1 {
		t.Fatalf("expected 1 vip, got %d", m.CountVirtualIPs())
	}

	got, ok := m.GetVirtualIP("vip-1")
	if !ok || got.ID != "vip-1" {
		t.Fatal("expected to get vip vip-1")
	}

	if err := m.RemoveVirtualIP("vip-1"); err != nil {
		t.Fatalf("remove vip: %v", err)
	}
	if m.CountVirtualIPs() != 0 {
		t.Fatalf("expected 0 vips after removal, got %d", m.CountVirtualIPs())
	}
	if err := m.RemoveVirtualIP("vip-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerEnableDisableVIP(t *testing.T) {
	m := NewNATManager()
	v := mustVIP(t, "vip-1")
	if err := m.AddVirtualIP(v); err != nil {
		t.Fatalf("add vip: %v", err)
	}

	if err := m.EnableVirtualIP("vip-1", false); err != nil {
		t.Fatalf("disable vip: %v", err)
	}
	got, ok := m.GetVirtualIP("vip-1")
	if !ok || got.Enabled {
		t.Fatal("expected vip disabled")
	}

	if err := m.EnableVirtualIP("vip-1", true); err != nil {
		t.Fatalf("enable vip: %v", err)
	}
	got, _ = m.GetVirtualIP("vip-1")
	if !got.Enabled {
		t.Fatal("expected vip enabled")
	}

	if err := m.EnableVirtualIP("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidVIP(t *testing.T) {
	m := NewNATManager()
	v := mustVIP(t, "vip-1")
	v.ExtIP = "not-an-ip"
	if err := m.AddVirtualIP(v); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}

	v.ExtIP = "203.0.113.10"
	v.ExtPort = 0
	if err := m.AddVirtualIP(v); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for zero port, got %v", err)
	}
}

func TestManagerNAT1toOneCRUD(t *testing.T) {
	m := NewNATManager()
	n := mustNAT1to1(t, "nat1-1")
	if err := m.AddNAT1toOne(n); err != nil {
		t.Fatalf("add 1:1: %v", err)
	}
	if m.CountNAT1toOne() != 1 {
		t.Fatalf("expected 1 one-to-one, got %d", m.CountNAT1toOne())
	}
	got, ok := m.GetNAT1toOne("nat1-1")
	if !ok || got.PublicIP != "203.0.113.10" {
		t.Fatal("expected to get 1:1 nat1-1")
	}
	if err := m.RemoveNAT1toOne("nat1-1"); err != nil {
		t.Fatalf("remove 1:1: %v", err)
	}
	if err := m.RemoveNAT1toOne("nat1-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := m.EnableNAT1toOne("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidNAT1toOne(t *testing.T) {
	m := NewNATManager()
	n := mustNAT1to1(t, "nat1-1")
	n.PublicIP = "bad-ip"
	if err := m.AddNAT1toOne(n); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}

func TestManagerPoolCRUD(t *testing.T) {
	m := NewNATManager()
	p := mustPool(t, "pool-1")
	if err := m.AddNATPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}
	if m.CountNATPools() != 1 {
		t.Fatalf("expected 1 pool, got %d", m.CountNATPools())
	}
	got, ok := m.GetNATPool("pool-1")
	if !ok || got.Address != "1.2.3.4-1.2.3.10" {
		t.Fatal("expected to get pool pool-1")
	}
	if err := m.RemoveNATPool("pool-1"); err != nil {
		t.Fatalf("remove pool: %v", err)
	}
	if err := m.RemoveNATPool("pool-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := m.EnableNATPool("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerPoolValidation(t *testing.T) {
	m := NewNATManager()
	p := mustPool(t, "pool-1")
	p.Address = "not-an-ip"
	if err := m.AddNATPool(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bad single IP, got %v", err)
	}

	p.Address = "1.2.3.4-bad"
	if err := m.AddNATPool(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bad range, got %v", err)
	}

	// valid single IP
	p.Address = "1.2.3.4"
	if err := m.AddNATPool(p); err != nil {
		t.Fatalf("expected valid single IP, got %v", err)
	}
}

func TestManagerCentralRuleCRUD(t *testing.T) {
	m := NewNATManager()
	c := mustCentral(t, "central-1")
	if err := m.AddCentralRule(c); err != nil {
		t.Fatalf("add central: %v", err)
	}
	if m.CountCentralRules() != 1 {
		t.Fatalf("expected 1 central rule, got %d", m.CountCentralRules())
	}
	got, ok := m.GetCentralRule("central-1")
	if !ok || got.SNATPool != "pool-1" {
		t.Fatal("expected to get central rule central-1")
	}
	if err := m.RemoveCentralRule("central-1"); err != nil {
		t.Fatalf("remove central: %v", err)
	}
	if err := m.RemoveCentralRule("central-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := m.EnableCentralRule("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerCentralRuleValidation(t *testing.T) {
	m := NewNATManager()
	c := mustCentral(t, "central-1")
	c.NATAction = NATDNAT
	c.DNATAddress = ""
	if err := m.AddCentralRule(c); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for dnat without address, got %v", err)
	}

	c.NATAction = NATSNAT
	c.SNATPool = ""
	c.DNATAddress = "10.0.0.1"
	if err := m.AddCentralRule(c); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for snat without pool, got %v", err)
	}

	c.NATAction = "bogus"
	if err := m.AddCentralRule(c); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bogus action, got %v", err)
	}
}

func TestListVirtualIPsSorted(t *testing.T) {
	m := NewNATManager()
	for _, id := range []string{"c", "a", "b"} {
		v := mustVIP(t, id)
		if err := m.AddVirtualIP(v); err != nil {
			t.Fatalf("add vip: %v", err)
		}
	}
	list := m.ListVirtualIPs()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}

func TestRenderVIP(t *testing.T) {
	m := NewNATManager()
	v := mustVIP(t, "vip-1")
	if err := m.AddVirtualIP(v); err != nil {
		t.Fatalf("add vip: %v", err)
	}

	cmds := m.Render(NATRender{Table: "cfw", ZoneIF: zoneIF{"WAN": {"eth1"}}})
	joined := strings.Join(cmds, "\n")
	want := "add rule inet cfw prerouting daddr 203.0.113.10 tcp dport 80 dnat to 10.0.0.50:8080"
	if !strings.Contains(joined, want) {
		t.Fatalf("expected VIP DNAT rule %q, got:\n%s", want, joined)
	}
}

func TestRenderNAT1toOne(t *testing.T) {
	m := NewNATManager()
	n := mustNAT1to1(t, "nat1-1")
	if err := m.AddNAT1toOne(n); err != nil {
		t.Fatalf("add 1:1: %v", err)
	}

	cmds := m.Render(NATRender{Table: "cfw"})
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "add rule inet cfw prerouting daddr 203.0.113.10 dnat to 10.0.0.50") {
		t.Fatalf("expected 1:1 DNAT rule, got:\n%s", joined)
	}
	if !strings.Contains(joined, "add rule inet cfw postrouting saddr 10.0.0.50 snat to 203.0.113.10") {
		t.Fatalf("expected 1:1 SNAT rule, got:\n%s", joined)
	}
}

func TestRenderCentralRuleSNAT(t *testing.T) {
	m := NewNATManager()
	c := mustCentral(t, "central-1")
	if err := m.AddCentralRule(c); err != nil {
		t.Fatalf("add central: %v", err)
	}

	cmds := m.Render(NATRender{Table: "cfw", ZoneIF: zoneIF{"LAN": {"eth0"}, "WAN": {"eth1"}}})
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "add rule inet cfw postrouting") {
		t.Fatalf("expected postrouting SNAT rule, got:\n%s", joined)
	}
	if !strings.Contains(joined, "snat to pool-1") {
		t.Fatalf("expected snat to pool-1, got:\n%s", joined)
	}
	if !strings.Contains(joined, "iifname \"eth0\"") {
		t.Fatalf("expected src zone interface eth0, got:\n%s", joined)
	}
}

func TestRenderCentralRuleDNAT(t *testing.T) {
	m := NewNATManager()
	c := mustCentral(t, "central-1")
	c.NATAction = NATDNAT
	c.DNATAddress = "10.0.0.50"
	c.DNATPort = 8080
	c.SNATPool = ""
	if err := m.AddCentralRule(c); err != nil {
		t.Fatalf("add central: %v", err)
	}

	cmds := m.Render(NATRender{Table: "cfw"})
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "add rule inet cfw prerouting") {
		t.Fatalf("expected prerouting DNAT rule, got:\n%s", joined)
	}
	if !strings.Contains(joined, "dnat to 10.0.0.50:8080") {
		t.Fatalf("expected dnat to 10.0.0.50:8080, got:\n%s", joined)
	}
}

func TestRenderDisabledNotRendered(t *testing.T) {
	m := NewNATManager()
	v := mustVIP(t, "vip-1")
	v.Enabled = false
	if err := m.AddVirtualIP(v); err != nil {
		t.Fatalf("add vip: %v", err)
	}

	cmds := m.Render(NATRender{Table: "cfw"})
	if len(cmds) != 0 {
		t.Fatalf("expected no commands for disabled vip, got %v", cmds)
	}
}

func TestRenderDefaultTable(t *testing.T) {
	m := NewNATManager()
	v := mustVIP(t, "vip-1")
	if err := m.AddVirtualIP(v); err != nil {
		t.Fatalf("add vip: %v", err)
	}

	cmds := m.Render(NATRender{}) // empty table → default "cfw"
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "add rule inet cfw prerouting") {
		t.Fatalf("expected default table cfw, got:\n%s", joined)
	}
}
