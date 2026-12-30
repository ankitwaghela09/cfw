package sdwan

import (
	"testing"
)

func TestLinkValidate(t *testing.T) {
	l := &Link{
		ID:       "wan1",
		Name:     "Primary WAN",
		Type:     LinkTypeEthernet,
		Interface: "eth1",
		Gateway:  "10.0.0.1",
		Weight:   100,
		Enabled:  true,
	}
	if err := l.Validate(); err != nil {
		t.Fatalf("expected valid link, got: %v", err)
	}

	l.ID = ""
	if err := l.Validate(); err == nil {
		t.Fatal("expected error for empty ID")
	}
	l.ID = "wan1"
	l.Gateway = "not-an-ip"
	if err := l.Validate(); err == nil {
		t.Fatal("expected error for invalid gateway")
	}
	l.Gateway = "10.0.0.1"
	l.Interface = ""
	if err := l.Validate(); err == nil {
		t.Fatal("expected error for empty interface")
	}
}

func TestLinkHealthy(t *testing.T) {
	l := &Link{ID: "w1", Status: LinkStatusUp}
	if !l.IsHealthy() {
		t.Fatal("expected up link to be healthy")
	}

	l.Status = LinkStatusDegraded
	if !l.IsHealthy() {
		t.Fatal("expected degraded link to be healthy")
	}

	l.Status = LinkStatusDown
	if l.IsHealthy() {
		t.Fatal("expected down link to not be healthy")
	}

	l.Status = LinkStatusDisabled
	if l.IsHealthy() {
		t.Fatal("expected disabled link to not be healthy")
	}
}

func TestLinkListByID(t *testing.T) {
	ll := LinkList{
		{ID: "a", Name: "a", Interface: "eth0", Gateway: "10.0.0.1"},
		{ID: "b", Name: "b", Interface: "eth1", Gateway: "10.0.0.2"},
	}
	if ll.ByID("b").Name != "b" {
		t.Fatal("expected link b")
	}
	if ll.ByID("missing") != nil {
		t.Fatal("expected nil for missing link")
	}
	if ll.ByInterface("eth1").ID != "b" {
		t.Fatal("expected link by interface eth1")
	}
}

func TestInMemoryStoreCRUD(t *testing.T) {
	s := NewInMemoryStore()

	l := &Link{ID: "w1", Name: "wan1", Interface: "eth0", Gateway: "10.0.0.1"}
	if err := s.CreateLink(l); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.CreateLink(&Link{ID: "w1", Name: "dup", Interface: "eth0", Gateway: "10.0.0.1"}); err == nil {
		t.Fatal("expected duplicate create to fail")
	}

	got, ok := s.GetLink("w1")
	if !ok || got.Name != "wan1" {
		t.Fatalf("get failed: %+v %v", got, ok)
	}

	l2 := &Link{ID: "w1", Name: "updated", Interface: "eth0", Gateway: "10.0.0.1"}
	if err := s.UpdateLink("w1", l2); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, _ = s.GetLink("w1")
	if got.Name != "updated" {
		t.Fatalf("expected updated name, got %s", got.Name)
	}

	if err := s.DeleteLink("w1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := s.GetLink("w1"); ok {
		t.Fatal("expected link deleted")
	}

	ls := s.Links()
	if len(ls) != 0 {
		t.Fatalf("expected empty list, got %d", len(ls))
	}
}
