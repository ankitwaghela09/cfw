package dhcp

import (
	"errors"
	"net"
	"testing"
	"time"
)

func parseIP(t *testing.T, s string) net.IP {
	t.Helper()
	ip := net.ParseIP(s)
	if ip == nil {
		t.Fatalf("invalid ip %q", s)
	}
	return ip
}

func parseMask() net.IPMask {
	return net.CIDRMask(24, 32)
}

func mustPool(t *testing.T, id string) *Pool {
	t.Helper()
	return &Pool{
		ID:         id,
		Name:       id,
		Interface:  "eth0",
		Mode:       PoolModeServer,
		RangeStart: parseIP(t, "10.0.0.100"),
		RangeEnd:   parseIP(t, "10.0.0.200"),
		Gateway:    parseIP(t, "10.0.0.1"),
		SubnetMask: parseMask(),
		DNSServers: []net.IP{parseIP(t, "8.8.8.8")},
		LeaseTime:  time.Hour,
		Enabled:    true,
	}
}

func TestManagerAddGetRemovePool(t *testing.T) {
	m := NewPoolManager()

	p := mustPool(t, "pool-1")
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}
	if err := m.AddPool(p); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if m.CountPools() != 1 {
		t.Fatalf("expected 1 pool, got %d", m.CountPools())
	}

	got, ok := m.GetPool("pool-1")
	if !ok || got.ID != "pool-1" {
		t.Fatal("expected to get pool pool-1")
	}

	if err := m.RemovePool("pool-1"); err != nil {
		t.Fatalf("remove pool: %v", err)
	}
	if m.CountPools() != 0 {
		t.Fatalf("expected 0 pools after removal, got %d", m.CountPools())
	}
	if err := m.RemovePool("pool-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerEnableDisablePool(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}

	if err := m.EnablePool("pool-1", false); err != nil {
		t.Fatalf("disable pool: %v", err)
	}
	got, ok := m.GetPool("pool-1")
	if !ok || got.Enabled {
		t.Fatal("expected pool disabled")
	}

	if err := m.EnablePool("pool-1", true); err != nil {
		t.Fatalf("enable pool: %v", err)
	}
	got, _ = m.GetPool("pool-1")
	if !got.Enabled {
		t.Fatal("expected pool enabled")
	}

	if err := m.EnablePool("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidPool(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	p.Interface = ""
	if err := m.AddPool(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for empty interface, got %v", err)
	}

	p.Interface = "eth0"
	p.RangeEnd = parseIP(t, "10.0.0.50") // end < start
	if err := m.AddPool(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bad range, got %v", err)
	}
}

func TestAllocateAndGetLease(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}

	lease, err := m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:01", "host-1")
	if err != nil {
		t.Fatalf("allocate lease: %v", err)
	}
	if lease.MACAddress != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("expected mac aa:bb:cc:dd:ee:01, got %s", lease.MACAddress)
	}
	if lease.Hostname != "host-1" {
		t.Fatalf("expected hostname host-1, got %s", lease.Hostname)
	}
	if lease.IPAddress == nil {
		t.Fatal("expected allocated ip")
	}

	got, ok := m.GetLease("aa:bb:cc:dd:ee:01")
	if !ok || got.MACAddress != "aa:bb:cc:dd:ee:01" {
		t.Fatal("expected to get lease for aa:bb:cc:dd:ee:01")
	}
}

func TestAllocateLeaseRenewal(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}

	lease1, err := m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:02", "host-1")
	if err != nil {
		t.Fatalf("allocate lease: %v", err)
	}

	// Renew same MAC -> same IP
	lease2, err := m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:02", "host-1")
	if err != nil {
		t.Fatalf("allocate lease renewal: %v", err)
	}
	if lease2.IPAddress.String() != lease1.IPAddress.String() {
		t.Fatalf("expected same ip on renewal, got %s vs %s", lease2.IPAddress, lease1.IPAddress)
	}
}

func TestAllocateLeaseDifferentMACsGetDifferentIPs(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}

	l1, err := m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:01", "h1")
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	l2, err := m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:02", "h2")
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if l1.IPAddress.String() == l2.IPAddress.String() {
		t.Fatal("expected different ips for different macs")
	}
}

func TestAllocateLeasePoolNotFound(t *testing.T) {
	m := NewPoolManager()
	_, err := m.AllocateLease("missing", "aa:bb:cc:dd:ee:01", "h1")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestAllocateLeasePoolDisabled(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	p.Enabled = false
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}

	_, err := m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:01", "h1")
	if err == nil {
		t.Fatal("expected error allocating on disabled pool")
	}
}

func TestReleaseLease(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}

	if _, err := m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:01", "h1"); err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if m.CountLeases() != 1 {
		t.Fatalf("expected 1 lease, got %d", m.CountLeases())
	}

	if err := m.ReleaseLease("aa:bb:cc:dd:ee:01"); err != nil {
		t.Fatalf("release lease: %v", err)
	}
	if m.CountLeases() != 0 {
		t.Fatalf("expected 0 leases after release, got %d", m.CountLeases())
	}
	if err := m.ReleaseLease("aa:bb:cc:dd:ee:01"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestListLeasesSorted(t *testing.T) {
	m := NewPoolManager()
	p := mustPool(t, "pool-1")
	if err := m.AddPool(p); err != nil {
		t.Fatalf("add pool: %v", err)
	}

	m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:03", "h3")
	m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:01", "h1")
	m.AllocateLease("pool-1", "aa:bb:cc:dd:ee:02", "h2")

	list := m.ListLeases()
	macs := []string{list[0].MACAddress, list[1].MACAddress, list[2].MACAddress}
	if macs[0] != "aa:bb:cc:dd:ee:01" || macs[1] != "aa:bb:cc:dd:ee:02" || macs[2] != "aa:bb:cc:dd:ee:03" {
		t.Fatalf("expected sorted order, got %v", macs)
	}
}

func TestPoolListSorted(t *testing.T) {
	m := NewPoolManager()
	for _, id := range []string{"c", "a", "b"} {
		p := mustPool(t, id)
		if err := m.AddPool(p); err != nil {
			t.Fatalf("add pool: %v", err)
		}
	}
	list := m.ListPools()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}
