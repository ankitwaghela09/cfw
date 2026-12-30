package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Partition is an A/B partition identifier.
type Partition string

const (
	PartitionA Partition = "A"
	PartitionB Partition = "B"
)

// Other returns the opposite partition.
func (p Partition) Other() Partition {
	if p == PartitionA {
		return PartitionB
	}
	return PartitionA
}

// String returns the partition letter.
func (p Partition) String() string {
	return string(p)
}

// State is the upgrade state machine.
type State string

const (
	StateIdle      State = "idle"        // no upgrade in progress
	StateUpgrading State = "upgrading"   // writing image to passive partition
	StatePending   State = "pending"     // new partition booted, awaiting confirmation
	StateRollback  State = "rollback"    // rollback in progress
)

// Status is the current A/B upgrade status.
type Status struct {
	Active       Partition `json:"active"`
	Passive      Partition `json:"passive"`
	Target       Partition `json:"target"`       // partition being upgraded to (or empty)
	State        State     `json:"state"`
	Booted       Partition `json:"booted"`       // last confirmed successful boot partition
	UpgradeTime  string    `json:"upgrade_time,omitempty"`
	RollbackTime string    `json:"rollback_time,omitempty"`
	Error        string    `json:"error,omitempty"`
}

// Manager manages A/B firmware partitions and upgrades.
type Manager struct {
	dir        string
	active     Partition
	booted     Partition
	state      State
	target     Partition
	upgradeTime time.Time
	rollbackTime time.Time
	err        string
	mu         sync.RWMutex

	writeImage     func(partition Partition, imagePath string) error
	setBootPartition func(partition Partition) error
}

// NewManager creates an A/B upgrade manager using dir for persistent state.
func NewManager(dir string) *Manager {
	return &Manager{
		dir:              dir,
		active:           PartitionA,
		booted:           PartitionA,
		state:            StateIdle,
		writeImage:       writeImageReal,
		setBootPartition: setBootPartitionReal,
	}
}

// writeImageReal writes a firmware image to a partition's block device.
// In production this writes to /dev/sdX or similar; in tests it is replaced.
func writeImageReal(partition Partition, imagePath string) error {
	return fmt.Errorf("writeImageReal not implemented: partition %s image %s", partition, imagePath)
}

// setBootPartitionReal sets the bootloader's active partition.
// In production this updates grub/uefi boot config; in tests it is replaced.
func setBootPartitionReal(partition Partition) error {
	return fmt.Errorf("setBootPartitionReal not implemented: partition %s", partition)
}

// Active returns the currently active (booted from) partition.
func (m *Manager) Active() Partition {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.active
}

// Passive returns the passive (standby) partition.
func (m *Manager) Passive() Partition {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.active.Other()
}

// Target returns the partition currently being upgraded to, or empty if idle.
func (m *Manager) Target() Partition {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.target
}

// State returns the current upgrade state.
func (m *Manager) State() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

// Booted returns the last confirmed successful boot partition.
func (m *Manager) Booted() Partition {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.booted
}

// Error returns the last error, if any.
func (m *Manager) Error() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.err
}

// Status returns the full upgrade status.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return Status{
		Active:       m.active,
		Passive:      m.active.Other(),
		Target:       m.target,
		State:        m.state,
		Booted:       m.booted,
		UpgradeTime:  m.upgradeTime.Format(time.RFC3339),
		RollbackTime: m.rollbackTime.Format(time.RFC3339),
		Error:        m.err,
	}
}

// Upgrade writes a firmware image to the passive partition and flips the boot flag.
// After a successful upgrade, the new partition becomes active on next boot.
func (m *Manager) Upgrade(imagePath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.state != StateIdle {
		return fmt.Errorf("cannot upgrade: state is %s", m.state)
	}

	if imagePath == "" {
		return errors.New("image path is required")
	}

	passive := m.active.Other()

	m.state = StateUpgrading
	m.target = passive
	m.upgradeTime = time.Now()
	m.err = ""

	// Write the firmware image to the passive partition.
	if err := m.writeImage(passive, imagePath); err != nil {
		m.state = StateIdle
		m.target = ""
		m.err = fmt.Sprintf("image write failed: %v", err)
		return fmt.Errorf("upgrade failed: %w", err)
	}

	// Flip the boot flag to the passive partition so it boots next.
	if err := m.setBootPartition(passive); err != nil {
		m.state = StateIdle
		m.target = ""
		m.err = fmt.Sprintf("boot flag flip failed: %v", err)
		return fmt.Errorf("upgrade failed: %w", err)
	}

	// Mark the passive partition as the target; it becomes active on next boot.
	m.target = passive
	m.state = StatePending
	m.err = ""
	return nil
}

// ConfirmBoot marks the currently active partition as successfully booted.
// This should be called early in the boot process (e.g., from an init script)
// to prevent automatic rollback.
func (m *Manager) ConfirmBoot() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.state == StatePending && m.active != m.booted {
		m.booted = m.active
		m.state = StateIdle
		m.target = ""
		m.err = ""
	} else if m.state == StateIdle {
		m.booted = m.active
	}
	return nil
}

// Rollback switches back to the previously active partition.
// This is used when the new firmware fails to boot or is rejected.
func (m *Manager) Rollback() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.state == StateIdle {
		return errors.New("no upgrade to roll back")
	}

	// The partition to roll back to:
	// - If pending (upgrade written but not booted), active hasn't changed yet.
	// - If booted into the new partition, roll back to the other partition.
	var previous Partition
	if m.state == StatePending {
		previous = m.active
	} else {
		previous = m.active.Other()
	}

	m.state = StateRollback
	m.rollbackTime = time.Now()
	m.err = ""

	// Flip the boot flag back to the previous partition.
	if err := m.setBootPartition(previous); err != nil {
		m.state = StateIdle
		m.err = fmt.Sprintf("rollback boot flag failed: %v", err)
		return fmt.Errorf("rollback failed: %w", err)
	}

	m.active = previous
	m.target = ""
	m.state = StateIdle
	m.err = ""
	return nil
}

// SetActivePartition sets the active partition (used during boot to reflect
// what the bootloader actually booted from). Replaceable for testing.
func (m *Manager) SetActivePartition(p Partition) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if p != PartitionA && p != PartitionB {
		return fmt.Errorf("invalid partition %q", p)
	}

	m.active = p

	// If we were pending on this partition and it's now active, it's a successful boot.
	if m.state == StatePending && m.target == p {
		m.booted = p
		m.state = StateIdle
		m.target = ""
		m.err = ""
	} else if m.state == StateIdle {
		// Mark the currently active partition as successfully booted.
		m.booted = p
	}
	return nil
}

// SetWriteImage replaces the image-write seam (for testing).
func (m *Manager) SetWriteImage(fn func(partition Partition, imagePath string) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeImage = fn
}

// SetSetBootPartition replaces the boot-partition seam (for testing).
func (m *Manager) SetSetBootPartition(fn func(partition Partition) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setBootPartition = fn
}

// ensureDir creates the state directory if it doesn't exist.
func ensureDir(dir string) error {
	return os.MkdirAll(dir, 0o755)
}

// filepathFromPartition returns the state file path for a partition.
func filepathFromPartition(dir string, p Partition) string {
	return filepath.Join(dir, strings.ToLower(string(p)))
}
