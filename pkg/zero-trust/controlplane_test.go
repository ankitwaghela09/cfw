package zero_trust

import (
	"testing"
)

func TestControlPlaneConfig(t *testing.T) {
	c := Config{
		Enabled:            true,
		Mode:               ModeCentralized,
		ListenAddr:         "0.0.0.0:8443",
		CertFile:           "/etc/cfw/certs/server.crt",
		KeyFile:            "/etc/cfw/certs/server.key",
		CAFile:             "/etc/cfw/certs/ca.crt",
		HeartbeatInterval:  10,
		HeartbeatTimeout:   30,
		ZeroTouchProvision: true,
	}
	cp := NewControlPlane(c)

	cfg := cp.Config()
	if !cfg.Enabled || cfg.Mode != ModeCentralized || cfg.ListenAddr != "0.0.0.0:8443" {
		t.Fatal("config not applied correctly")
	}
	if cfg.HeartbeatInterval != 10 || cfg.HeartbeatTimeout != 30 {
		t.Fatal("heartbeat config not applied correctly")
	}
	if !cfg.ZeroTouchProvision {
		t.Fatal("expected zero touch provisioning enabled")
	}
}

func TestControlPlaneAddRemoveEP(t *testing.T) {
	cp := NewControlPlane(Config{Enabled: true})

	ep := &EnforcementPoint{
		ID:       "ep-001",
		Name:     "edge-001",
		Location: "branch-1",
		Status:   "online",
		Version:  "1.0.0",
	}

	cp.mu.Lock()
	cp.points[ep.ID] = ep
	cp.mu.Unlock()

	eps := cp.EnforcementPoints()
	if len(eps) != 1 {
		t.Fatalf("expected 1 enforcement point, got %d", len(eps))
	}
	if eps[0].ID != "ep-001" || eps[0].Status != "online" {
		t.Fatal("expected enforcement point ep-001 online")
	}

	cp.mu.Lock()
	delete(cp.points, "ep-001")
	cp.mu.Unlock()

	if len(cp.EnforcementPoints()) != 0 {
		t.Fatal("expected 0 enforcement points after removal")
	}
}

func TestControlPlaneIsRunning(t *testing.T) {
	cp := NewControlPlane(Config{Enabled: true})
	if cp.IsRunning() {
		t.Fatal("expected not running initially")
	}

	cp.mu.Lock()
	cp.running = true
	cp.mu.Unlock()

	if !cp.IsRunning() {
		t.Fatal("expected running after setting")
	}
}

func TestControlPlaneExtractDeviceID(t *testing.T) {
	cp := NewControlPlane(Config{Enabled: true})
	_ = cp

	id := extractDeviceID("/api/v1/enforcement/edge-001/heartbeat")
	if id != "edge-001" {
		t.Fatalf("expected device ID edge-001, got %s", id)
	}

	id = extractDeviceID("/api/v1/enforcement/edge-002/config")
	if id != "edge-002" {
		t.Fatalf("expected device ID edge-002, got %s", id)
	}

	id = extractDeviceID("/api/v1/enforcement/")
	if id != "" {
		t.Fatalf("expected empty device ID, got %s", id)
	}
}
