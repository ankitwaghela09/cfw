package sdwan

import (
	"testing"
)

func TestManagerStartStop(t *testing.T) {
	store := NewInMemoryStore()
	store.CreateLink(&Link{ID: "w1", Name: "wan1", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true})

	m := NewManager(store)
	if m.Running() {
		t.Fatal("expected not running initially")
	}

	if err := m.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !m.Running() {
		t.Fatal("expected running after start")
	}

	if err := m.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if m.Running() {
		t.Fatal("expected not running after stop")
	}
}

func TestManagerStartTwice(t *testing.T) {
	store := NewInMemoryStore()
	m := NewManager(store)

	if err := m.Start(); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := m.Start(); err == nil {
		t.Fatal("expected error starting twice")
	}
	m.Stop()
}

func TestManagerLinkStatus(t *testing.T) {
	store := NewInMemoryStore()
	store.CreateLink(&Link{ID: "w1", Name: "wan1", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp})
	store.CreateLink(&Link{ID: "w2", Name: "wan2", Interface: "eth1", Gateway: "10.0.0.2", Enabled: true, Status: LinkStatusDown})

	m := NewManager(store)
	status := m.LinkStatus()
	if status["w1"] != LinkStatusUp {
		t.Fatalf("expected w1 up, got %v", status["w1"])
	}
	if status["w2"] != LinkStatusDown {
		t.Fatalf("expected w2 down, got %v", status["w2"])
	}
}

func TestManagerAddGetDeleteRoute(t *testing.T) {
	store := NewInMemoryStore()
	m := NewManager(store)

	r := &RouteRule{
		ID:       "r1",
		Name:     "route-to-wan1",
		SrcZone:  "LAN",
		DstZone:  "WAN",
		Strategy: "primary_backup",
		Action:   RouteActionFailover,
		Enabled:  true,
	}
	if err := m.AddRoute(r); err != nil {
		t.Fatalf("add route: %v", err)
	}

	got, ok := m.GetRoute("r1")
	if !ok || got.ID != "r1" {
		t.Fatalf("get route failed: %+v %v", got, ok)
	}

	routes := m.Routes()
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}

	if err := m.DeleteRoute("r1"); err != nil {
		t.Fatalf("delete route: %v", err)
	}
	if _, ok := m.GetRoute("r1"); ok {
		t.Fatal("expected route deleted")
	}
}

func TestManagerAddRouteInvalidStrategy(t *testing.T) {
	store := NewInMemoryStore()
	m := NewManager(store)

	r := &RouteRule{
		ID:       "r1",
		Strategy: "bogus",
	}
	if err := m.AddRoute(r); err == nil {
		t.Fatal("expected error for invalid strategy")
	}
}

func TestManagerSelectLinkNoRoutes(t *testing.T) {
	store := NewInMemoryStore()
	store.CreateLink(&Link{ID: "w1", Name: "wan1", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp})
	m := NewManager(store)

	link, rule := m.SelectLink("src_zone=LAN,dst_zone=WAN")
	if link != nil || rule != nil {
		t.Fatalf("expected nil link and rule with no routes, got %+v %+v", link, rule)
	}
}

func TestManagerSelectLinkWithRoute(t *testing.T) {
	store := NewInMemoryStore()
	store.CreateLink(&Link{ID: "w1", Name: "wan1", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp})
	store.CreateLink(&Link{ID: "w2", Name: "wan2", Interface: "eth1", Gateway: "10.0.0.2", Enabled: true, Status: LinkStatusDown})
	m := NewManager(store)

	r := &RouteRule{
		ID:       "r1",
		Name:     "lan-to-wan",
		SrcZone:  "LAN",
		DstZone:  "WAN",
		Strategy: PrimaryBackup,
		Action:   RouteActionFailover,
		Enabled:  true,
	}
	if err := m.AddRoute(r); err != nil {
		t.Fatalf("add route: %v", err)
	}

	link, rule := m.SelectLink("src_zone=LAN,dst_zone=WAN")
	if link == nil {
		t.Fatal("expected a link to be selected")
	}
	if link.ID != "w1" {
		t.Fatalf("expected link w1 (w2 is down), got %s", link.ID)
	}
	if rule == nil || rule.ID != "r1" {
		t.Fatalf("expected rule r1, got %+v", rule)
	}
}

func TestManagerStatus(t *testing.T) {
	store := NewInMemoryStore()
	store.CreateLink(&Link{ID: "w1", Name: "wan1", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp})
	m := NewManager(store)

	status := m.Status()
	if status["running"] != false {
		t.Fatalf("expected running=false, got %v", status["running"])
	}
	links, ok := status["links"].(map[string]interface{})
	if !ok {
		t.Fatal("expected links map in status")
	}
	if _, ok := links["w1"]; !ok {
		t.Fatal("expected w1 in links")
	}
	if status["links_total"] != 1 {
		t.Fatalf("expected links_total=1, got %v", status["links_total"])
	}
	if status["links_up"] != 1 {
		t.Fatalf("expected links_up=1, got %v", status["links_up"])
	}
}

func TestRouteRuleTrafficMatch(t *testing.T) {
	r := &RouteRule{
		ID:       "r1",
		SrcZone:  "LAN",
		DstZone:  "WAN",
		Service:  []string{"tcp/443"},
		Enabled:  true,
	}

	if !r.trafficMatches("src_zone=LAN,dst_zone=WAN,service=tcp/443") {
		t.Fatal("expected match")
	}
	if r.trafficMatches("src_zone=WAN,dst_zone=LAN") {
		t.Fatal("expected no match for wrong src zone")
	}
	if r.trafficMatches("src_zone=LAN,dst_zone=WAN,service=tcp/80") {
		t.Fatal("expected no match for wrong service")
	}
}
