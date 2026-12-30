//go:build !linux
// +build !linux

package xdp

import (
	"errors"
	"fmt"
	"net"
)

// stubDataplane is the non-Linux implementation that returns ErrNotSupported.
// Used so the code compiles and tests can run on platforms without libbpf/XDP.
type stubDataplane struct {
	stats *Stats
}

// Compile-time check that stubDataplane implements Dataplane.
var _ Dataplane = (*stubDataplane)(nil)

// newDataplane creates a stub XDP dataplane for non-Linux platforms.
func newDataplane() (Dataplane, error) {
	return nil, ErrNotSupported
}

// Supported returns false on non-Linux platforms.
func (d *stubDataplane) Supported() bool {
	return false
}

// LoadProgram always returns ErrNotSupported.
func (d *stubDataplane) LoadProgram(name string, filename string) (uint32, error) {
	return 0, ErrNotSupported
}

// UnloadProgram always returns ErrNotSupported.
func (d *stubDataplane) UnloadProgram(fd uint32) error {
	return ErrNotSupported
}

// Attach always returns ErrNotSupported.
func (d *stubDataplane) Attach(fd uint32, iface string) error {
	return ErrNotSupported
}

// Detach always returns ErrNotSupported.
func (d *stubDataplane) Detach(iface string) error {
	return ErrNotSupported
}

// AddRule validates but does not attach (no-op on stub).
func (d *stubDataplane) AddRule(rule *Rule) error {
	if rule == nil {
		return errors.New("rule is required")
	}
	if rule.ID == "" {
		return errors.New("rule ID is required")
	}
	return nil
}

// RemoveRule always returns an error on stub (no rules are stored persistently).
func (d *stubDataplane) RemoveRule(id string) error {
	return fmt.Errorf("rule %q not found on stub dataplane", id)
}

// EnableRule always returns an error on stub.
func (d *stubDataplane) EnableRule(id string, enabled bool) error {
	return fmt.Errorf("rule %q not found on stub dataplane", id)
}

// ListRules returns an empty list on stub.
func (d *stubDataplane) ListRules() []*Rule {
	return nil
}

// Stats returns current (zero) statistics.
func (d *stubDataplane) Stats() Stats {
	return d.stats.Snapshot()
}

// parseIPv4 parses "A.B.C.D" into net.IP on the stub (net package is available on all platforms).
func parseIPv4(value string) net.IP {
	return net.ParseIP(value)
}


