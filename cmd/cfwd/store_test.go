package main

import (
	"os"
	"path/filepath"
	"testing"

	"cfw/pkg/policy"
)

func testPolicy(id string) *policy.Policy {
	return &policy.Policy{
		ID:       id,
		Name:     "test-" + id,
		SrcZone:  "LAN",
		DstZone:  "WAN",
		SrcAddr:  []*policy.Address{policy.InlineCIDR("10.0.0.0/24")},
		DstAddr:  []*policy.Address{policy.InlineCIDR("192.168.0.0/24")},
		Service:  []*policy.Service{policy.InlineTCP(80)},
		Action:   policy.ActionAccept,
		Log:      true,
		Enabled:  true,
		Schedule: "always",
		NATMode:  policy.NATNone,
	}
}

func TestMemoryStoreCRUD(t *testing.T) {
	s := NewMemoryStore()
	if !s.ValidAPIKey("admin") {
		t.Fatal("expected default admin key to be valid")
	}
	if s.ValidAPIKey("nope") {
		t.Fatal("expected unknown key to be invalid")
	}

	p := testPolicy("p1")
	if err := s.CreatePolicy(p); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.CreatePolicy(testPolicy("p1")); err == nil {
		t.Fatal("expected duplicate create to fail")
	}

	got, ok := s.GetPolicy("p1")
	if !ok || got.Name != "test-p1" {
		t.Fatalf("get failed: %+v %v", got, ok)
	}

	p2 := testPolicy("p1")
	p2.Name = "updated"
	if err := s.UpdatePolicy("p1", p2); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := s.UpdatePolicy("missing", p2); err == nil {
		t.Fatal("expected update missing to fail")
	}
	got, _ = s.GetPolicy("p1")
	if got.Name != "updated" {
		t.Fatalf("expected updated name, got %s", got.Name)
	}

	if err := s.DeletePolicy("p1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := s.DeletePolicy("p1"); err == nil {
		t.Fatal("expected delete missing to fail")
	}
	if _, ok := s.GetPolicy("p1"); ok {
		t.Fatal("expected policy to be deleted")
	}

	pl := s.Policies()
	if len(pl) != 0 {
		t.Fatalf("expected empty list, got %d", len(pl))
	}
}

func TestMemoryStoreOrder(t *testing.T) {
	s := NewMemoryStore()
	s.CreatePolicy(testPolicy("a"))
	s.CreatePolicy(testPolicy("b"))
	s.CreatePolicy(testPolicy("c"))
	pl := s.Policies()
	if len(pl) != 3 || pl[0].ID != "a" || pl[1].ID != "b" || pl[2].ID != "c" {
		t.Fatalf("expected insertion order a,b,c, got %v", pl)
	}
}

func TestFileStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	s, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	p := testPolicy("f1")
	if err := s.CreatePolicy(p); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.CreatePolicy(testPolicy("f2")); err != nil {
		t.Fatalf("create2: %v", err)
	}

	// Reload from disk
	s2, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore reload: %v", err)
	}
	pl := s2.Policies()
	if len(pl) != 2 {
		t.Fatalf("expected 2 policies after reload, got %d", len(pl))
	}
	if pl[0].ID != "f1" || pl[1].ID != "f2" {
		t.Fatalf("expected order f1,f2, got %v", pl)
	}
	if !s2.ValidAPIKey("admin") {
		t.Fatal("expected default admin key after reload")
	}

	// Delete and confirm persisted
	if err := s2.DeletePolicy("f1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	s3, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore after delete: %v", err)
	}
	pl = s3.Policies()
	if len(pl) != 1 || pl[0].ID != "f2" {
		t.Fatalf("expected only f2 after delete, got %v", pl)
	}

	// cleanup
	os.Remove(path)
}
