package vrf

import (
	"net"
	"testing"

	"cfw/pkg/router"
)

func TestVRFManagerDefaultVRF(t *testing.T) {
	m := NewManager()

	vrf, ok := m.GetVRF(0)
	if !ok || vrf.Name != "default" {
		t.Fatal("expected default VRF 0 named 'default'")
	}
	if !vrf.Enabled {
		t.Fatal("expected default VRF enabled")
	}
}

func TestVRFCreateAndList(t *testing.T) {
	m := NewManager()

	v1, err := m.CreateVRF("customer-a", "Customer A VRF")
	if err != nil {
		t.Fatalf("create VRF: %v", err)
	}
	if v1.ID != 1 || v1.Name != "customer-a" {
		t.Fatalf("expected VRF id 1 name customer-a, got %+v", v1)
	}

	_, err = m.CreateVRF("customer-b", "Customer B VRF")
	if err != nil {
		t.Fatalf("create VRF: %v", err)
	}

	vrfs := m.ListVRFs()
	if len(vrfs) != 3 {
		t.Fatalf("expected 3 VRFs, got %d", len(vrfs))
	}
}

func TestVFRDuplicateName(t *testing.T) {
	m := NewManager()
	m.CreateVRF("customer-a", "Customer A")
	if _, err := m.CreateVRF("customer-a", "Customer A again"); err == nil {
		t.Fatal("expected error for duplicate VRF name")
	}
}

func TestVFRGetByName(t *testing.T) {
	m := NewManager()
	m.CreateVRF("customer-a", "Customer A")

	v, ok := m.GetVRFByName("customer-a")
	if !ok || v.ID != 1 {
		t.Fatal("expected to find VRF customer-a")
	}
	if _, ok := m.GetVRFByName("nonexistent"); ok {
		t.Fatal("expected not found for nonexistent VRF")
	}
}

func TestVFRDelete(t *testing.T) {
	m := NewManager()
	m.CreateVRF("customer-a", "Customer A")

	if err := m.DeleteVRF(1); err != nil {
		t.Fatalf("delete VRF: %v", err)
	}
	if _, ok := m.GetVRF(1); ok {
		t.Fatal("expected VRF 1 deleted")
	}

	if err := m.DeleteVRF(0); err == nil {
		t.Fatal("expected error deleting default VRF")
	}
	if err := m.DeleteVRF(999); err == nil {
		t.Fatal("expected error deleting nonexistent VRF")
	}
}

func TestVRFRouteTableIsolation(t *testing.T) {
	m := NewManager()
	m.CreateVRF("customer-a", "Customer A")

	m.vrfs[0].RouteTable.Add(&router.Route{
		Destination: "10.0.0.0/24",
		Gateway:     "10.0.0.1",
		Interface:   "eth0",
		Type:        router.RouteTypeStatic,
		Metric:      10,
		AdminDist:   1,
	})

	m.vrfs[1].RouteTable.Add(&router.Route{
		Destination: "10.0.0.0/24",
		Gateway:     "10.0.0.2",
		Interface:   "eth1",
		Type:        router.RouteTypeStatic,
		Metric:      10,
		AdminDist:   1,
	})

	r0 := m.Lookup(0, net.ParseIP("10.0.0.5"))
	if r0 == nil || r0.Gateway != "10.0.0.1" {
		t.Fatalf("expected VRF 0 route via 10.0.0.1, got %+v", r0)
	}

	r1 := m.Lookup(1, net.ParseIP("10.0.0.5"))
	if r1 == nil || r1.Gateway != "10.0.0.2" {
		t.Fatalf("expected VRF 1 route via 10.0.0.2, got %+v", r1)
	}

	if r := m.Lookup(999, net.ParseIP("10.0.0.5")); r != nil {
		t.Fatal("expected nil for nonexistent VRF")
	}
}

func TestVRFLeakPolicy(t *testing.T) {
	m := NewManager()
	m.CreateVRF("customer-a", "Customer A")

	policy := &RouteLeakPolicy{
		ID:        "leak-1",
		SourceVRF: 1,
		DestVRF:   0,
		Prefixes:  []string{"10.0.0.0/24"},
		Action:    "permit",
		Enabled:   true,
	}
	if err := m.AddLeakPolicy(policy); err != nil {
		t.Fatalf("add leak policy: %v", err)
	}

	policies := m.LeakPolicies()
	if len(policies) != 1 {
		t.Fatalf("expected 1 leak policy, got %d", len(policies))
	}

	if err := m.RemoveLeakPolicy("leak-1"); err != nil {
		t.Fatalf("remove leak policy: %v", err)
	}
	if len(m.LeakPolicies()) != 0 {
		t.Fatal("expected 0 leak policies after removal")
	}
}
