package router

import (
	"net"
	"testing"

	"cfw/pkg/router/bgp"
	"cfw/pkg/router/ospf"
)

func TestRouteTableLongestPrefixMatch(t *testing.T) {
	rt := NewRouteTable()

	rt.Add(&Route{Destination: "10.0.0.0/8", Gateway: "10.0.0.1", Interface: "eth0", Type: RouteTypeStatic, Metric: 10, AdminDist: 1})
	rt.Add(&Route{Destination: "10.0.1.0/24", Gateway: "10.0.1.1", Interface: "eth1", Type: RouteTypeStatic, Metric: 10, AdminDist: 1})

	// 10.0.1.5 matches both /8 and /24 - /24 wins (longest prefix)
	r := rt.Lookup(net.ParseIP("10.0.1.5"))
	if r == nil || r.Destination != "10.0.1.0/24" {
		t.Fatalf("expected /24 match, got %+v", r)
	}

	// 10.0.2.5 matches only /8
	r = rt.Lookup(net.ParseIP("10.0.2.5"))
	if r == nil || r.Destination != "10.0.0.0/8" {
		t.Fatalf("expected /8 match, got %+v", r)
	}

	// 192.168.1.1 matches nothing
	r = rt.Lookup(net.ParseIP("192.168.1.1"))
	if r != nil {
		t.Fatalf("expected no match, got %+v", r)
	}
}

func TestRouteTableAdminDistanceTiebreak(t *testing.T) {
	rt := NewRouteTable()

	// Two routes to same prefix, different admin distances
	rt.Add(&Route{Destination: "10.0.0.0/24", Gateway: "10.0.0.1", Interface: "eth0", Type: RouteTypeStatic, Metric: 10, AdminDist: 1})
	rt.Add(&Route{Destination: "10.0.0.0/24", Gateway: "10.0.0.2", Interface: "eth1", Type: RouteTypeStatic, Metric: 10, AdminDist: 5})

	r := rt.Lookup(net.ParseIP("10.0.0.5"))
	if r == nil || r.Gateway != "10.0.0.1" {
		t.Fatalf("expected admin distance 1 route (gateway 10.0.0.1), got %+v", r)
	}
}

func TestRouteTableMetricTiebreak(t *testing.T) {
	rt := NewRouteTable()

	rt.Add(&Route{Destination: "10.0.0.0/24", Gateway: "10.0.0.1", Interface: "eth0", Type: RouteTypeStatic, Metric: 100, AdminDist: 1})
	rt.Add(&Route{Destination: "10.0.0.0/24", Gateway: "10.0.0.2", Interface: "eth1", Type: RouteTypeStatic, Metric: 10, AdminDist: 1})

	r := rt.Lookup(net.ParseIP("10.0.0.5"))
	if r == nil || r.Gateway != "10.0.0.2" {
		t.Fatalf("expected lower metric route (gateway 10.0.0.2), got %+v", r)
	}
}

func TestRouterStaticRoute(t *testing.T) {
	r := NewRouter()

	if err := r.AddStaticRoute("192.168.1.0/24", "10.0.0.1", "eth0", 10); err != nil {
		t.Fatalf("add static route: %v", err)
	}

	route := r.RouteTable().Lookup(net.ParseIP("192.168.1.5"))
	if route == nil || route.Type != RouteTypeStatic {
		t.Fatalf("expected static route, got %+v", route)
	}

	r.RemoveStaticRoute("192.168.1.0/24")
	if r.RouteTable().Lookup(net.ParseIP("192.168.1.5")) != nil {
		t.Fatal("expected route removed")
	}
}

func TestRouterConfigureBGP(t *testing.T) {
	r := NewRouter()

	cfg := &bgp.BGPConfig{
		ASN:       65001,
		RouterID:  "1.1.1.1",
		Enabled:   true,
		Neighbors: []bgp.BGPPeer{
			{PeerASN: 65002, PeerIP: "10.0.0.2", Multihop: false, BFD: true},
		},
	}
	if err := r.ConfigureBGP(cfg); err != nil {
		t.Fatalf("configure BGP: %v", err)
	}

	if r.bgpCfg.ASN != 65001 || !r.bgpCfg.Enabled {
		t.Fatal("BGP config not applied")
	}
}

func TestRouterConfigureOSPF(t *testing.T) {
	r := NewRouter()

	cfg := &ospf.OSPFConfig{
		RouterID:   "1.1.1.1",
		Enabled:    true,
		Areas:      []ospf.OSPFArea{{AreaID: "0.0.0.0"}},
		Interfaces: []ospf.OSPFInterface{{Interface: "eth0", AreaID: "0.0.0.0", Cost: 10}},
		AuthMD5:    "secret",
	}
	if err := r.ConfigureOSPF(cfg); err != nil {
		t.Fatalf("configure OSPF: %v", err)
	}

	if !r.ospfCfg.Enabled || r.ospfCfg.RouterID != "1.1.1.1" {
		t.Fatal("OSPF config not applied")
	}
}

func TestRouterStatus(t *testing.T) {
	r := NewRouter()
	r.AddStaticRoute("10.0.0.0/24", "10.0.0.1", "eth0", 10)

	status := r.Status()
	if status["routes"] != 1 {
		t.Fatalf("expected 1 route, got %v", status["routes"])
	}
}

var _ = net.IPv4zero
