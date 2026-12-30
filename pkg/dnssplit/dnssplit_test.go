package dnssplit

import (
	"testing"
)

func mustView(t *testing.T, id, zone string) *View {
	t.Helper()
	return &View{
		ID:     id,
		Name:   id,
		Zone:   zone,
		Enabled: true,
	}
}

func mustRecord(name, rtype, value string) *Record {
	return &Record{
		Name:    name,
		Type:    rtype,
		Value:   value,
		TTL:     300,
		Enabled: true,
	}
}

func TestManagerAddGetRemoveView(t *testing.T) {
	m := NewViewManager()

	v := mustView(t, "view-1", "lan")
	if err := m.AddView(v); err != nil {
		t.Fatalf("add view: %v", err)
	}
	if err := m.AddView(v); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if m.CountViews() != 1 {
		t.Fatalf("expected 1 view, got %d", m.CountViews())
	}

	got, ok := m.GetView("view-1")
	if !ok || got.ID != "view-1" {
		t.Fatal("expected to get view view-1")
	}

	if err := m.RemoveView("view-1"); err != nil {
		t.Fatalf("remove view: %v", err)
	}
	if m.CountViews() != 0 {
		t.Fatalf("expected 0 views after removal, got %d", m.CountViews())
	}
	if err := m.RemoveView("view-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerEnableDisableView(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "view-1", "lan")
	if err := m.AddView(v); err != nil {
		t.Fatalf("add view: %v", err)
	}

	if err := m.EnableView("view-1", false); err != nil {
		t.Fatalf("disable view: %v", err)
	}
	got, ok := m.GetView("view-1")
	if !ok || got.Enabled {
		t.Fatal("expected view disabled")
	}

	if err := m.EnableView("view-1", true); err != nil {
		t.Fatalf("enable view: %v", err)
	}
	got, _ = m.GetView("view-1")
	if !got.Enabled {
		t.Fatal("expected view enabled")
	}

	if err := m.EnableView("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidView(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "view-1", "")
	if err := m.AddView(v); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for empty zone, got %v", err)
	}
}

func TestAddGetRemoveRecord(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "view-1", "lan")
	if err := m.AddView(v); err != nil {
		t.Fatalf("add view: %v", err)
	}

	r := mustRecord("example.com", "A", "10.0.0.50")
	if err := m.AddRecord("view-1", r); err != nil {
		t.Fatalf("add record: %v", err)
	}
	if err := m.AddRecord("view-1", r); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	n, ok := m.CountRecords("view-1")
	if !ok || n != 1 {
		t.Fatalf("expected 1 record, got %d ok=%v", n, ok)
	}

	got, ok := m.GetRecord("view-1", "example.com", "A")
	if !ok || got.Value != "10.0.0.50" {
		t.Fatal("expected to get record example.com A")
	}

	if err := m.RemoveRecord("view-1", "example.com", "A"); err != nil {
		t.Fatalf("remove record: %v", err)
	}
	if err := m.RemoveRecord("view-1", "example.com", "A"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := m.RemoveRecord("missing", "example.com", "A"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for missing view, got %v", err)
	}
}

func TestEnableRecord(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "view-1", "lan")
	if err := m.AddView(v); err != nil {
		t.Fatalf("add view: %v", err)
	}
	m.AddRecord("view-1", mustRecord("example.com", "A", "10.0.0.50"))

	if err := m.EnableRecord("view-1", "example.com", "A", false); err != nil {
		t.Fatalf("disable record: %v", err)
	}
	got, ok := m.GetRecord("view-1", "example.com", "A")
	if !ok || got.Enabled {
		t.Fatal("expected record disabled")
	}

	if err := m.EnableRecord("view-1", "example.com", "A", true); err != nil {
		t.Fatalf("enable record: %v", err)
	}
	got, _ = m.GetRecord("view-1", "example.com", "A")
	if !got.Enabled {
		t.Fatal("expected record enabled")
	}

	if err := m.EnableRecord("missing", "example.com", "A", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestInvalidRecord(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "view-1", "lan")
	if err := m.AddView(v); err != nil {
		t.Fatalf("add view: %v", err)
	}

	r := mustRecord("", "A", "10.0.0.50")
	if err := m.AddRecord("view-1", r); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for empty name, got %v", err)
	}

	r = mustRecord("example.com", "bogus", "10.0.0.50")
	if err := m.AddRecord("view-1", r); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bogus type, got %v", err)
	}

	r = mustRecord("example.com", "A", "not-an-ip")
	if err := m.AddRecord("view-1", r); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for non-IP A value, got %v", err)
	}
}

func TestLookupExactMatch(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "lan-view", "lan")
	m.AddView(v)
	m.AddRecord("lan-view", mustRecord("example.com", "A", "10.0.0.50"))

	val, ok := m.Lookup("lan", "example.com", "A")
	if !ok || val != "10.0.0.50" {
		t.Fatalf("expected 10.0.0.50, got %q ok=%v", val, ok)
	}
}

func TestLookupDifferentZoneReturnsNotFound(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "lan-view", "lan")
	m.AddView(v)
	m.AddRecord("lan-view", mustRecord("example.com", "A", "10.0.0.50"))

	// same name but different zone -> no view for "wan"
	val, ok := m.Lookup("wan", "example.com", "A")
	if ok {
		t.Fatalf("expected not found for zone wan, got %q", val)
	}
}

func TestLookupSplitHorizon(t *testing.T) {
	m := NewViewManager()
	m.AddView(mustView(t, "lan-view", "lan"))
	m.AddRecord("lan-view", mustRecord("example.com", "A", "10.0.0.50"))

	m.AddView(mustView(t, "wan-view", "wan"))
	m.AddRecord("wan-view", mustRecord("example.com", "A", "203.0.113.10"))

	// Same name, different zones -> different IPs
	lanVal, _ := m.Lookup("lan", "example.com", "A")
	wanVal, _ := m.Lookup("wan", "example.com", "A")
	if lanVal != "10.0.0.50" {
		t.Fatalf("expected lan 10.0.0.50, got %q", lanVal)
	}
	if wanVal != "203.0.113.10" {
		t.Fatalf("expected wan 203.0.113.10, got %q", wanVal)
	}
}

func TestLookupDefaultFallback(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "lan-view", "lan")
	v.Default = "0.0.0.0"
	m.AddView(v)

	val, ok := m.Lookup("lan", "nonexistent.example.com", "A")
	if !ok || val != "0.0.0.0" {
		t.Fatalf("expected default 0.0.0.0, got %q ok=%v", val, ok)
	}
}

func TestLookupDisabledViewNotUsed(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "lan-view", "lan")
	v.Enabled = false
	m.AddView(v)
	m.AddRecord("lan-view", mustRecord("example.com", "A", "10.0.0.50"))

	val, ok := m.Lookup("lan", "example.com", "A")
	if ok {
		t.Fatalf("expected not found for disabled view, got %q", val)
	}
}

func TestLookupForInterface(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "lan-view", "lan")
	m.AddView(v)
	m.AddRecord("lan-view", mustRecord("example.com", "A", "10.0.0.50"))

	zoneMap := map[string]string{"eth0": "lan"}
	val, ok := m.LookupForInterface("eth0", "example.com", "A", zoneMap)
	if !ok || val != "10.0.0.50" {
		t.Fatalf("expected 10.0.0.50, got %q ok=%v", val, ok)
	}

	// interface not in map -> not found
	val, _ = m.LookupForInterface("eth1", "example.com", "A", zoneMap)
	if val != "" {
		t.Fatalf("expected empty for unknown interface, got %q", val)
	}
}

func TestListViewsSorted(t *testing.T) {
	m := NewViewManager()
	for _, id := range []string{"c", "a", "b"} {
		v := mustView(t, id, "zone")
		if err := m.AddView(v); err != nil {
			t.Fatalf("add view: %v", err)
		}
	}
	list := m.ListViews()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}

func TestListRecords(t *testing.T) {
	m := NewViewManager()
	v := mustView(t, "view-1", "lan")
	m.AddView(v)
	m.AddRecord("view-1", mustRecord("zeta.com", "A", "1.1.1.1"))
	m.AddRecord("view-1", mustRecord("alpha.com", "CNAME", "cname.example.com"))
	m.AddRecord("view-1", mustRecord("alpha.com", "A", "2.2.2.2"))

	list, ok := m.ListRecords("view-1")
	if !ok || len(list) != 3 {
		t.Fatalf("expected 3 records, got %d ok=%v", len(list), ok)
	}
	if list[0].Name != "alpha.com" || list[0].Type != "A" {
		t.Fatalf("expected alpha.com A first, got %s %s", list[0].Name, list[0].Type)
	}
	if list[1].Name != "alpha.com" || list[1].Type != "CNAME" {
		t.Fatalf("expected alpha.com CNAME second, got %s %s", list[1].Name, list[1].Type)
	}
	if list[2].Name != "zeta.com" {
		t.Fatalf("expected zeta.com third, got %s", list[2].Name)
	}

	// missing view
	_, ok = m.ListRecords("missing")
	if ok {
		t.Fatal("expected not found for missing view")
	}
}
