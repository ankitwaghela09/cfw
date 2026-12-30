package dr

import (
	"testing"
	"time"
)

func TestDRConfig(t *testing.T) {
	c := Config{
		Enabled:         true,
		Mode:            ModeActiveActive,
		RemoteSiteURL:   "https://dr-site.example.com",
		RPOSeconds:      300,
		RTOSeconds:      1800,
		ReplicationMode: "both",
	}
	m := NewManager(c)
	cfg := m.Config()
	if !cfg.Enabled || cfg.Mode != ModeActiveActive || cfg.RPOSeconds != 300 || cfg.RTOSeconds != 1800 {
		t.Fatal("config not applied correctly")
	}
}

func TestDRSiteStatus(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	local, remote := m.GetStatus()
	if local != SiteStatusOnline || remote != SiteStatusOnline {
		t.Fatal("expected both sites online initially")
	}

	m.SetLocalStatus(SiteStatusDegraded)
	local, _ = m.GetStatus()
	if local != SiteStatusDegraded {
		t.Fatalf("expected local site degraded, got %v", local)
	}
	_ = remote
}

func TestDRCanFailover(t *testing.T) {
	m := NewManager(Config{Enabled: true, Mode: ModeActivePassive})

	if !m.CanFailover() {
		t.Fatal("expected remote online, can failover")
	}
	if !m.CanFailback() {
		t.Fatal("expected local online, can failback")
	}

	m.SetRemoteStatus(SiteStatusOffline)
	if m.CanFailover() {
		t.Fatal("expected remote offline, cannot failover")
	}
}

func TestDRLastSync(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	now := time.Now()
	m.SetLastSync(now)
	if m.LastSync() != now {
		t.Fatal("expected last sync time set")
	}
}
