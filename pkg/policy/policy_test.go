package policy

import (
	"net"
	"testing"
)

func TestPolicyFirstMatch(t *testing.T) {
	srcIP := net.ParseIP("10.0.0.5")
	dstIP := net.ParseIP("192.168.0.50")

	list := PolicyList{
		{ID: "1", Name: "deny-ssh", SrcZone: "LAN", DstZone: "WAN",
			SrcAddr: []*Address{InlineCIDR("10.0.0.0/24")}, DstAddr: []*Address{InlineCIDR("192.168.0.0/24")},
			Service: []*Service{InlineTCP(22)}, Action: ActionDeny, Enabled: true},
		{ID: "2", Name: "allow-http", SrcZone: "LAN", DstZone: "WAN",
			SrcAddr: []*Address{InlineCIDR("10.0.0.0/24")}, DstAddr: []*Address{InlineCIDR("192.168.0.0/24")},
			Service: []*Service{InlineTCP(80)}, Action: ActionAccept, Enabled: true},
	}

	// SSH matches rule 1 (deny) — first match wins even though rule 2 would allow.
	p := list.Eval("LAN", "WAN", srcIP, dstIP, ProtocolTCP, 22)
	if p == nil || p.ID != "1" || p.Action != ActionDeny {
		t.Fatalf("expected deny rule 1 for SSH, got %+v", p)
	}

	// HTTP matches rule 2 (allow).
	p = list.Eval("LAN", "WAN", srcIP, dstIP, ProtocolTCP, 80)
	if p == nil || p.ID != "2" || p.Action != ActionAccept {
		t.Fatalf("expected allow rule 2 for HTTP, got %+v", p)
	}

	// No match -> implicit deny (nil).
	p = list.Eval("LAN", "WAN", srcIP, dstIP, ProtocolTCP, 443)
	if p != nil {
		t.Fatalf("expected nil for unmatched port 443, got %+v", p)
	}

	// Disabled rule is skipped.
	disabled := PolicyList{
		{ID: "1", Name: "disabled", Enabled: false, Action: ActionAccept},
		{ID: "2", Name: "catch-all", Action: ActionDeny, Enabled: true},
	}
	p = disabled.Eval("LAN", "WAN", srcIP, dstIP, ProtocolTCP, 80)
	if p == nil || p.ID != "2" {
		t.Fatalf("expected rule 2 to match after skipping disabled rule 1, got %+v", p)
	}
}

func TestAddressContains(t *testing.T) {
	host := Host("web1", "10.0.0.1")
	if !host.Contains(net.ParseIP("10.0.0.1")) {
		t.Fatal("host should contain its own IP")
	}
	if host.Contains(net.ParseIP("10.0.0.2")) {
		t.Fatal("host should not contain another IP")
	}

	subnet := Subnet("lan", "10.0.0.0/24")
	if !subnet.Contains(net.ParseIP("10.0.0.254")) {
		t.Fatal("subnet should contain 10.0.0.254")
	}
	if subnet.Contains(net.ParseIP("10.0.1.1")) {
		t.Fatal("subnet should not contain 10.0.1.1")
	}

	g := Group("all", host, subnet)
	if !g.Contains(net.ParseIP("10.0.0.1")) {
		t.Fatal("group should contain host member")
	}
	if !g.Contains(net.ParseIP("10.0.0.50")) {
		t.Fatal("group should contain subnet member IP")
	}
	if g.Contains(net.ParseIP("172.16.0.1")) {
		t.Fatal("group should not contain unrelated IP")
	}
}

func TestServiceContains(t *testing.T) {
	httpSvc := TCP("http", 80)
	if !httpSvc.Contains(ProtocolTCP, 80) {
		t.Fatal("tcp/80 should match http service")
	}
	if httpSvc.Contains(ProtocolTCP, 443) {
		t.Fatal("tcp/443 should not match http service")
	}
	if httpSvc.Contains(ProtocolUDP, 80) {
		t.Fatal("udp/80 should not match tcp service")
	}

	any := AnyService()
	if !any.Contains(ProtocolTCP, 12345) {
		t.Fatal("any service should match tcp/12345")
	}
	if !any.Contains(ProtocolUDP, 53) {
		t.Fatal("any service should match udp/53")
	}

	rangeSvc := TCP("high-ports", 1024, 65535)
	if !rangeSvc.Contains(ProtocolTCP, 1024) {
		t.Fatal("should match port 1024")
	}
	if !rangeSvc.Contains(ProtocolTCP, 65535) {
		t.Fatal("should match port 65535")
	}
	if rangeSvc.Contains(ProtocolTCP, 1023) {
		t.Fatal("should not match port 1023")
	}

	grp := ServiceGroup("web", TCP("http", 80), TCP("https", 443))
	if !grp.Contains(ProtocolTCP, 443) {
		t.Fatal("group should contain https member")
	}
	if grp.Contains(ProtocolTCP, 8080) {
		t.Fatal("group should not contain 8080")
	}
}
