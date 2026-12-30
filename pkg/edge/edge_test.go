package edge

import (
	"testing"
)

func TestEdgeNodeStatus(t *testing.T) {
	e := NewEdgeNodeAgent(Config{
		Enabled:       true,
		Mode:          ModeManaged,
		OrchestratorURL: "https://orchestrator.example.com",
		DeviceID:      "edge-001",
	})

	if e.Status() != "initializing" {
		t.Fatalf("expected initializing status, got %s", e.Status())
	}
}

func TestEdgeNodeConfig(t *testing.T) {
	c := Config{
		Enabled:            true,
		Mode:               ModeManaged,
		OrchestratorURL:    "https://orchestrator.example.com",
		DeviceID:           "edge-001",
		HeartbeatInterval:  10,
		HeartbeatTimeout:   30,
		DisklessBoot:       true,
		ZeroTouchProvision: true,
	}
	e := NewEdgeNodeAgent(c)

	cfg := e.Config()
	if !cfg.Enabled || cfg.Mode != ModeManaged || !cfg.DisklessBoot || !cfg.ZeroTouchProvision {
		t.Fatal("config not applied correctly")
	}
	if cfg.HeartbeatInterval != 10 || cfg.HeartbeatTimeout != 30 {
		t.Fatal("heartbeat config not applied correctly")
	}
}

func TestEdgeNodeIsZeroTouchEnabled(t *testing.T) {
	e := NewEdgeNodeAgent(Config{
		Enabled:            true,
		Mode:               ModeManaged,
		OrchestratorURL:    "https://orchestrator.example.com",
		DeviceID:           "edge-001",
		ZeroTouchProvision: true,
	})

	if !e.IsZeroTouchEnabled() {
		t.Fatal("expected zero touch provisioning enabled")
	}

	e2 := NewEdgeNodeAgent(Config{
		Enabled:       true,
		Mode:          ModeManaged,
		OrchestratorURL: "https://orchestrator.example.com",
		DeviceID:      "edge-002",
	})
	if e2.IsZeroTouchEnabled() {
		t.Fatal("expected zero touch provisioning disabled")
	}
}

func TestEdgeNodeIsDisklessBoot(t *testing.T) {
	e := NewEdgeNodeAgent(Config{
		Enabled:       true,
		Mode:          ModeManaged,
		OrchestratorURL: "https://orchestrator.example.com",
		DeviceID:      "edge-001",
		DisklessBoot:  true,
	})

	if !e.IsDisklessBoot() {
		t.Fatal("expected diskless boot enabled")
	}

	e2 := NewEdgeNodeAgent(Config{
		Enabled:       true,
		Mode:          ModeManaged,
		OrchestratorURL: "https://orchestrator.example.com",
		DeviceID:      "edge-002",
	})
	if e2.IsDisklessBoot() {
		t.Fatal("expected diskless boot disabled")
	}
}
