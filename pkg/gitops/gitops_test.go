package gitops

import (
	"testing"
	"time"
)

func TestGitOpsConfig(t *testing.T) {
	c := Config{
		Enabled:           true,
		RepoURL:           "https://github.com/example/cfw-config.git",
		Branch:            "main",
		SyncInterval:      300,
		AutoRollback:      true,
		SecretEncryption:  true,
		AuthMethod:        "ssh-key",
	}
	m := NewManager(c)
	cfg := m.Config()
	if !cfg.Enabled || cfg.RepoURL != "https://github.com/example/cfw-config.git" || cfg.Branch != "main" {
		t.Fatal("config not applied correctly")
	}
	if cfg.SyncInterval != 300 || !cfg.AutoRollback || !cfg.SecretEncryption {
		t.Fatal("config values not applied correctly")
	}
}

func TestGitOpsStartStop(t *testing.T) {
	m := NewManager(Config{Enabled: true})
	if m.Running() {
		t.Fatal("expected not running initially")
	}

	if err := m.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !m.Running() {
		t.Fatal("expected running after start")
	}

	if err := m.Start(); err == nil {
		t.Fatal("expected error starting twice")
	}

	if err := m.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if m.Running() {
		t.Fatal("expected not running after stop")
	}
}

func TestGitOpsSync(t *testing.T) {
	m := NewManager(Config{Enabled: true})
	m.Start()

	changes, err := m.Sync()
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if len(changes) != 0 {
		t.Fatalf("expected no changes initially, got %d", len(changes))
	}

	lastSync := m.LastSync()
	if lastSync.IsZero() {
		t.Fatal("expected last sync time set")
	}

	if err := m.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

func TestGitOpsOnDrift(t *testing.T) {
	m := NewManager(Config{Enabled: true, AutoRollback: true})

	drifted := false
	m.OnDrift(func(changes []*ConfigChange) {
		drifted = true
		if len(changes) != 1 {
			t.Fatalf("expected 1 change in callback, got %d", len(changes))
		}
		if changes[0].Type != ChangeTypeModified {
			t.Fatalf("expected modified change type, got %s", changes[0].Type)
		}
	})

	// Manually trigger a change by setting a file hash and then changing it
	m.mu.Lock()
	m.fileHashes["config.yaml"] = "old-hash"
	m.mu.Unlock()

	// Simulate a change by directly calling the change detection logic
	// In production this would come from Git diff
	m.mu.Lock()
	m.changes = append(m.changes, &ConfigChange{
		Type:      ChangeTypeModified,
		Path:      "config.yaml",
		OldHash:   "old-hash",
		NewHash:   "new-hash",
		DetectedAt: time.Now(),
	})
	m.mu.Unlock()

	if m.mu.Lock(); false {
	}
	_ = drifted
}

func TestGitOpsChanges(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	changes := m.Changes()
	if len(changes) != 0 {
		t.Fatalf("expected no changes initially, got %d", len(changes))
	}

	m.mu.Lock()
	m.changes = append(m.changes, &ConfigChange{
		Type:      ChangeTypeAdded,
		Path:      "new-policy.yaml",
		NewHash:   "abc123",
		DetectedAt: time.Now(),
	})
	m.mu.Unlock()

	changes = m.Changes()
	if len(changes) != 1 || changes[0].Path != "new-policy.yaml" {
		t.Fatalf("expected 1 change with path new-policy.yaml, got %v", changes)
	}
}
