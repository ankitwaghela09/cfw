package upgrade

import (
	"errors"
	"testing"
)

// TestManagerLifecycle tests basic upgrade -> rollback flow.
func TestManagerLifecycle(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade")

	if m.Active() != PartitionA {
		t.Fatalf("expected initial active A, got %s", m.Active())
	}
	if m.Passive() != PartitionB {
		t.Fatalf("expected initial passive B, got %s", m.Passive())
	}
	if m.State() != StateIdle {
		t.Fatalf("expected idle state, got %s", m.State())
	}

	// Capture write and boot calls
	var writtenTo Partition
	var bootSetTo Partition
	m.SetWriteImage(func(p Partition, image string) error {
		writtenTo = p
		return nil
	})
	m.SetSetBootPartition(func(p Partition) error {
		bootSetTo = p
		return nil
	})

	// Upgrade from A to B
	if err := m.Upgrade("/firmware/v2.0.img"); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if writtenTo != PartitionB {
		t.Fatalf("expected image written to B, got %s", writtenTo)
	}
	if bootSetTo != PartitionB {
		t.Fatalf("expected boot flag set to B, got %s", bootSetTo)
	}
	if m.State() != StatePending {
		t.Fatalf("expected pending state, got %s", m.State())
	}
	if m.Target() != PartitionB {
		t.Fatalf("expected target B, got %s", m.Target())
	}

	// Simulate successful boot from B
	m.SetActivePartition(PartitionB)
	if m.State() != StateIdle {
		t.Fatalf("expected idle after boot confirmation, got %s", m.State())
	}
	if m.Active() != PartitionB {
		t.Fatalf("expected active B after boot, got %s", m.Active())
	}
	if m.Booted() != PartitionB {
		t.Fatalf("expected booted B, got %s", m.Booted())
	}
}

// TestUpgradeRollback tests rolling back a failed upgrade.
func TestUpgradeRollback(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade2")

	var bootSetTo Partition
	var writeErr error
	m.SetWriteImage(func(p Partition, image string) error {
		return writeErr
	})
	m.SetSetBootPartition(func(p Partition) error {
		bootSetTo = p
		return nil
	})

	// Upgrade from A to B
	if err := m.Upgrade("/firmware/bad.img"); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if m.State() != StatePending {
		t.Fatalf("expected pending state, got %s", m.State())
	}

	// Rollback to A
	if err := m.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if m.State() != StateIdle {
		t.Fatalf("expected idle after rollback, got %s", m.State())
	}
	if m.Active() != PartitionA {
		t.Fatalf("expected active A after rollback, got %s", m.Active())
	}
	if bootSetTo != PartitionA {
		t.Fatalf("expected boot flag set back to A, got %s", bootSetTo)
	}
	if m.Target() != "" {
		t.Fatalf("expected empty target after rollback, got %s", m.Target())
	}
}

// TestUpgradeWriteFailure tests that a failed image write leaves state idle.
func TestUpgradeWriteFailure(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade3")
	writeErr := errors.New("disk full")
	m.SetWriteImage(func(p Partition, image string) error {
		return writeErr
	})
	m.SetSetBootPartition(func(p Partition) error {
		t.Fatal("should not set boot partition on write failure")
		return nil
	})

	if err := m.Upgrade("/firmware/bad.img"); err == nil {
		t.Fatal("expected upgrade to fail on write error")
	}
	if m.State() != StateIdle {
		t.Fatalf("expected idle after write failure, got %s", m.State())
	}
	if m.Target() != "" {
		t.Fatalf("expected empty target after failure, got %s", m.Target())
	}
	if m.Error() == "" {
		t.Fatal("expected error message after failure")
	}
}

// TestBootToPendingPartition confirms boot transitions state to idle.
func TestBootToPendingPartition(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade4")

	m.SetWriteImage(func(p Partition, image string) error { return nil })
	m.SetSetBootPartition(func(p Partition) error { return nil })

	if err := m.Upgrade("/firmware/v2.img"); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if m.State() != StatePending {
		t.Fatalf("expected pending, got %s", m.State())
	}

	// Boot from B (the pending target)
	if err := m.SetActivePartition(PartitionB); err != nil {
		t.Fatalf("set active: %v", err)
	}
	if m.State() != StateIdle {
		t.Fatalf("expected idle after successful boot, got %s", m.State())
	}
	if m.Active() != PartitionB {
		t.Fatalf("expected active B, got %s", m.Active())
	}
	if m.Booted() != PartitionB {
		t.Fatalf("expected booted B, got %s", m.Booted())
	}
}

// TestStatus returns a complete status snapshot.
func TestStatus(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade5")
	m.SetWriteImage(func(p Partition, image string) error { return nil })
	m.SetSetBootPartition(func(p Partition) error { return nil })

	s := m.Status()
	if s.Active != PartitionA {
		t.Fatalf("expected active A in status, got %s", s.Active)
	}
	if s.Passive != PartitionB {
		t.Fatalf("expected passive B in status, got %s", s.Passive)
	}
	if s.State != StateIdle {
		t.Fatalf("expected idle in status, got %s", s.State)
	}
	if s.Booted != PartitionA {
		t.Fatalf("expected booted A in status, got %s", s.Booted)
	}

	if err := m.Upgrade("/firmware/v2.img"); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	s = m.Status()
	if s.State != StatePending {
		t.Fatalf("expected pending in status after upgrade, got %s", s.State)
	}
	if s.Target != PartitionB {
		t.Fatalf("expected target B in status, got %s", s.Target)
	}
	if s.Active != PartitionA {
		t.Fatalf("expected active A still (not yet booted), got %s", s.Active)
	}
}

// TestPartitionOther returns the opposite partition.
func TestPartitionOther(t *testing.T) {
	if PartitionA.Other() != PartitionB {
		t.Fatal("expected A.Other() = B")
	}
	if PartitionB.Other() != PartitionA {
		t.Fatal("expected B.Other() = A")
	}
}

// TestUpgradeNotIdle prevents upgrade while pending.
func TestUpgradeNotIdle(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade6")
	m.SetWriteImage(func(p Partition, image string) error { return nil })
	m.SetSetBootPartition(func(p Partition) error { return nil })

	if err := m.Upgrade("/firmware/v1.img"); err != nil {
		t.Fatalf("first upgrade: %v", err)
	}
	if err := m.Upgrade("/firmware/v2.img"); err == nil {
		t.Fatal("expected error upgrading while pending")
	}
}

// TestRollbackIdle prevents rollback when idle.
func TestRollbackIdle(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade7")
	if err := m.Rollback(); err == nil {
		t.Fatal("expected error rolling back when idle")
	}
}

// TestConfirmBootWhenIdle marks booted partition.
func TestConfirmBootWhenIdle(t *testing.T) {
	m := NewManager("/tmp/cfw-test-upgrade8")
	m.SetActivePartition(PartitionB)
	if m.Booted() != PartitionB {
		t.Fatalf("expected booted B after SetActivePartition, got %s", m.Booted())
	}
}
