package threatintel

import (
	"errors"
	"testing"
	"time"
)

func mustSource(t *testing.T, id string, typ SourceType, url string) *Source {
	t.Helper()
	return &Source{
		ID:       id,
		Name:     id,
		Type:     typ,
		URL:      url,
		Interval: time.Minute,
		Enabled:  true,
	}
}

func mustConsumer(t *testing.T, id string, typ SourceType) *Consumer {
	t.Helper()
	return &Consumer{
		ID:      id,
		Type:    typ,
		Enabled: true,
	}
}

func TestUpdaterAddGetRemoveSource(t *testing.T) {
	u := NewUpdater()

	s := mustSource(t, "src-1", SourceTypeIPSSignature, "https://fortiguard.example.com/ips")
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}
	if err := u.AddSource(s); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if u.CountSources() != 1 {
		t.Fatalf("expected 1 source, got %d", u.CountSources())
	}

	got, ok := u.GetSource("src-1")
	if !ok || got.ID != "src-1" {
		t.Fatal("expected to get source src-1")
	}

	if err := u.RemoveSource("src-1"); err != nil {
		t.Fatalf("remove source: %v", err)
	}
	if u.CountSources() != 0 {
		t.Fatalf("expected 0 sources after removal, got %d", u.CountSources())
	}
	if err := u.RemoveSource("src-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestUpdaterEnableDisableSource(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeIPSSignature, "https://example.com/ips")
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}

	if err := u.EnableSource("src-1", false); err != nil {
		t.Fatalf("disable source: %v", err)
	}
	got, ok := u.GetSource("src-1")
	if !ok || got.Enabled {
		t.Fatal("expected source disabled")
	}

	if err := u.EnableSource("src-1", true); err != nil {
		t.Fatalf("enable source: %v", err)
	}
	got, _ = u.GetSource("src-1")
	if !got.Enabled {
		t.Fatal("expected source enabled")
	}

	if err := u.EnableSource("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestUpdaterInvalidSource(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeIPSSignature, "not-a-url")
	if err := u.AddSource(s); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bad url, got %v", err)
	}

	s.URL = "https://example.com/ips"
	s.Type = "bogus"
	if err := u.AddSource(s); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bogus type, got %v", err)
	}

	s.Type = SourceTypeIPSSignature
	s.Interval = 0
	s.Enabled = true
	if err := u.AddSource(s); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for zero interval on enabled source, got %v", err)
	}
}

func TestRunUpdateSuccess(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeIPSSignature, "https://example.com/ips")
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}

	res, err := u.RunUpdate("src-1")
	if err != nil {
		t.Fatalf("run update: %v", err)
	}
	if res.Status != UpdateStatusSuccess {
		t.Fatalf("expected success, got %s", res.Status)
	}
	if res.Version == "" {
		t.Fatal("expected non-empty version")
	}

	got, ok := u.GetSource("src-1")
	if !ok || got.LastStatus != UpdateStatusSuccess {
		t.Fatalf("expected source status success, got %s", got.LastStatus)
	}
	if got.LastVersion != res.Version {
		t.Fatalf("expected version %s, got %s", res.Version, got.LastVersion)
	}
	if got.LastRun.IsZero() {
		t.Fatal("expected last_run set")
	}
}

func TestRunUpdateDisabledSource(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeIPSSignature, "https://example.com/ips")
	s.Enabled = false
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}

	_, err := u.RunUpdate("src-1")
	if err == nil {
		t.Fatal("expected error updating disabled source")
	}
}

func TestRunUpdateNotFound(t *testing.T) {
	u := NewUpdater()
	_, err := u.RunUpdate("missing")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestRunUpdateFailed(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeIPSSignature, "https://example.com/ips")
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}

	res, err := u.RunUpdateFailed("src-1", errors.New("network down"))
	if err != nil {
		t.Fatalf("run update failed: %v", err)
	}
	if res.Status != UpdateStatusFailed {
		t.Fatalf("expected failed, got %s", res.Status)
	}
	if res.Error != "network down" {
		t.Fatalf("expected error 'network down', got %q", res.Error)
	}

	got, ok := u.GetSource("src-1")
	if !ok || got.LastStatus != UpdateStatusFailed {
		t.Fatalf("expected source status failed, got %s", got.LastStatus)
	}
	if got.LastError != "network down" {
		t.Fatalf("expected last error 'network down', got %q", got.LastError)
	}
}

func TestConsumerRegisterGetUnregister(t *testing.T) {
	u := NewUpdater()

	c := mustConsumer(t, "consumer-1", SourceTypeURLCategory)
	if err := u.RegisterConsumer(c); err != nil {
		t.Fatalf("register consumer: %v", err)
	}
	if err := u.RegisterConsumer(c); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if u.CountConsumers() != 1 {
		t.Fatalf("expected 1 consumer, got %d", u.CountConsumers())
	}

	got, ok := u.GetConsumer("consumer-1")
	if !ok || got.ID != "consumer-1" {
		t.Fatal("expected to get consumer consumer-1")
	}

	if err := u.UnregisterConsumer("consumer-1"); err != nil {
		t.Fatalf("unregister consumer: %v", err)
	}
	if u.CountConsumers() != 0 {
		t.Fatalf("expected 0 consumers after removal, got %d", u.CountConsumers())
	}
	if err := u.UnregisterConsumer("consumer-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestInvalidConsumer(t *testing.T) {
	u := NewUpdater()
	c := mustConsumer(t, "", SourceTypeURLCategory)
	if err := u.RegisterConsumer(c); err == nil {
		t.Fatal("expected error registering consumer with empty id")
	}

	c.ID = "consumer-1"
	c.Type = ""
	if err := u.RegisterConsumer(c); err == nil {
		t.Fatal("expected error registering consumer with empty type")
	}
}

func TestUpdateNotifiesConsumers(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeAntivirus, "https://example.com/av")
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}
	c := mustConsumer(t, "av-consumer", SourceTypeAntivirus)
	if err := u.RegisterConsumer(c); err != nil {
		t.Fatalf("register consumer: %v", err)
	}

	if _, err := u.RunUpdate("src-1"); err != nil {
		t.Fatalf("run update: %v", err)
	}

	got, ok := u.GetConsumer("av-consumer")
	if !ok || got.Version == "" {
		t.Fatalf("expected consumer version updated, got %q", got.Version)
	}
	if got.Updated.IsZero() {
		t.Fatal("expected consumer updated time set")
	}
}

func TestUpdateDoesNotNotifyMismatchedConsumer(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeAntivirus, "https://example.com/av")
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}
	c := mustConsumer(t, "url-consumer", SourceTypeURLCategory)
	if err := u.RegisterConsumer(c); err != nil {
		t.Fatalf("register consumer: %v", err)
	}

	if _, err := u.RunUpdate("src-1"); err != nil {
		t.Fatalf("run update: %v", err)
	}

	got, ok := u.GetConsumer("url-consumer")
	if !ok || got.Version != "" {
		t.Fatalf("expected consumer version not updated for mismatched type, got %q", got.Version)
	}
}

func TestDisabledConsumerNotNotified(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeAntivirus, "https://example.com/av")
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}
	c := mustConsumer(t, "av-consumer", SourceTypeAntivirus)
	c.Enabled = false
	if err := u.RegisterConsumer(c); err != nil {
		t.Fatalf("register consumer: %v", err)
	}

	if _, err := u.RunUpdate("src-1"); err != nil {
		t.Fatalf("run update: %v", err)
	}

	got, ok := u.GetConsumer("av-consumer")
	if !ok || got.Version != "" {
		t.Fatalf("expected disabled consumer version not updated, got %q", got.Version)
	}
}

func TestListSourcesSorted(t *testing.T) {
	u := NewUpdater()
	for _, id := range []string{"c", "a", "b"} {
		s := mustSource(t, id, SourceTypeURLCategory, "https://example.com/url")
		if err := u.AddSource(s); err != nil {
			t.Fatalf("add source: %v", err)
		}
	}
	list := u.ListSources()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}

func TestStartStop(t *testing.T) {
	u := NewUpdater()
	s := mustSource(t, "src-1", SourceTypeIPSSignature, "https://example.com/ips")
	s.Interval = 10 * time.Millisecond
	if err := u.AddSource(s); err != nil {
		t.Fatalf("add source: %v", err)
	}

	u.Start()
	// Let at least one tick occur.
	time.Sleep(50 * time.Millisecond)
	u.Stop()

	got, ok := u.GetSource("src-1")
	if !ok || got.LastStatus != UpdateStatusSuccess {
		t.Fatalf("expected source updated by scheduled loop, got %s", got.LastStatus)
	}
	if got.LastVersion == "" {
		t.Fatal("expected version set by scheduled loop")
	}

	// Starting again is a no-op (already stopped; restart allowed after stop).
	u.Start()
	time.Sleep(20 * time.Millisecond)
	u.Stop()
}
