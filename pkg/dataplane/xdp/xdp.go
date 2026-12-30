// Package xdp provides an XDP/eBPF fast-path data plane for the cfw firewall.
//
// XDP (eXpress Data Path) runs eBPF programs at the NIC driver level, before
// the kernel allocates an sk_buff, enabling very high packet processing rates
// (20-100+ Mpps per core) for simple drop/allow/forward decisions.
//
// Packets that do not match an XDP fast-path rule fall through to the kernel
// network stack where nftables handles complex stateful rules (NAT, conntrack,
// VPN, logging).
//
// This package defines the XDP dataplane interface. On Linux, the CGo
// implementation (xdp_linux.go) links against libbpf to load and attach XDP
// programs. On other platforms, a stub (xdp_stub.go) returns "not supported"
// errors so the code compiles and tests can run everywhere.
package xdp

import (
	"errors"
	"fmt"
	"net"
	"sync"
)

// Action is the verdict an XDP program returns for a packet.
type Action uint32

const (
	// XDP_ABORT: drop packet and return error.
	ActionAbort Action = 0
	// XDP_DROP: drop packet silently.
	ActionDrop Action = 1
	// XDP_PASS: pass packet up the kernel stack (to nftables).
	ActionPass Action = 2
	// XDP_TX: transmit packet back out the same interface.
	ActionTX Action = 3
	// XDP_REDIRECT: redirect packet to another interface.
	ActionRedirect Action = 4
)

// String renders the action for logging/display.
func (a Action) String() string {
	switch a {
	case ActionAbort:
		return "abort"
	case ActionDrop:
		return "drop"
	case ActionPass:
		return "pass"
	case ActionTX:
		return "tx"
	case ActionRedirect:
		return "redirect"
	default:
		return fmt.Sprintf("unknown(%d)", uint32(a))
	}
}

// MatchField is a packet field that an XDP rule can match on.
type MatchField string

const (
	MatchFieldSrcIP    MatchField = "src_ip"
	MatchFieldDstIP    MatchField = "dst_ip"
	MatchFieldSrcPort  MatchField = "src_port"
	MatchFieldDstPort  MatchField = "dst_port"
	MatchFieldProtocol MatchField = "protocol"
	MatchFieldIface    MatchField = "interface"
)

// Rule is a single XDP fast-path rule. Rules are evaluated first-match, top-down.
type Rule struct {
	ID       string      `json:"id"`
	Match    []Match     `json:"match"`
	Action   Action      `json:"action"`
	RedirectIface string   `json:"redirect_iface,omitempty"` // interface for ActionRedirect
	Enabled  bool        `json:"enabled"`
}

// Match is a single match condition (field, operator, value).
type Match struct {
	Field   MatchField `json:"field"`
	Operator string    `json:"operator"` // "==", "!=", "in", "not_in"
	Value   string    `json:"value"`    // string representation of the value
}

// Stats holds XDP dataplane statistics.
type Stats struct {
	mu            sync.RWMutex
	PacketsTotal  uint64 `json:"packets_total"`
	PacketsDropped uint64 `json:"packets_dropped"`
	PacketsPassed  uint64 `json:"packets_passed"`
	PacketsTX      uint64 `json:"packets_tx"`
	PacketsRedirected uint64 `json:"packets_redirected"`
	BytesTotal    uint64 `json:"bytes_total"`
	ErrorsTotal   uint64 `json:"errors_total"`
	ProgramsLoaded int   `json:"programs_loaded"`
	InterfacesAttached int `json:"interfaces_attached"`
}

// NewStats creates zeroed stats.
func NewStats() *Stats {
	return &Stats{}
}

// Record records a packet outcome.
func (s *Stats) Record(action Action, bytes uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.PacketsTotal++
	s.BytesTotal += bytes
	switch action {
	case ActionDrop:
		s.PacketsDropped++
	case ActionPass:
		s.PacketsPassed++
	case ActionTX:
		s.PacketsTX++
	case ActionRedirect:
		s.PacketsRedirected++
	}
}

// Snapshot returns a copy of the current stats.
func (s *Stats) Snapshot() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Stats{
		PacketsTotal:     s.PacketsTotal,
		PacketsDropped:   s.PacketsDropped,
		PacketsPassed:    s.PacketsPassed,
		PacketsTX:        s.PacketsTX,
		PacketsRedirected: s.PacketsRedirected,
		BytesTotal:       s.BytesTotal,
		ErrorsTotal:      s.ErrorsTotal,
		ProgramsLoaded:   s.ProgramsLoaded,
		InterfacesAttached: s.InterfacesAttached,
	}
}

// ErrNotSupported is returned when XDP is not available on the current platform.
var ErrNotSupported = errors.New("XDP not supported on this platform")

// ErrAlreadyAttached is returned when an XDP program is already attached to an interface.
var ErrAlreadyAttached = errors.New("XDP program already attached to interface")

// ErrNotAttached is returned when no XDP program is attached to an interface.
var ErrNotAttached = errors.New("no XDP program attached to interface")

// Dataplane is the XDP fast-path data plane interface.
type Dataplane interface {
	// LoadProgram compiles and loads an eBPF program from source.
	// source is C source code for the XDP program.
	LoadProgram(name string, source string) (uint32, error)

	// UnloadProgram unloads a previously loaded eBPF program by FD.
	UnloadProgram(fd uint32) error

	// Attach attaches a loaded program to a network interface.
	Attach(fd uint32, iface string) error

	// Detach removes the XDP program from a network interface.
	Detach(iface string) error

	// AddRule adds a fast-path rule evaluated before packets reach nftables.
	// Rules are evaluated first-match, top-down.
	AddRule(rule *Rule) error

	// RemoveRule removes a rule by ID.
	RemoveRule(id string) error

	// EnableRule toggles a rule on or off.
	EnableRule(id string, enabled bool) error

	// ListRules returns all configured rules.
	ListRules() []*Rule

	// Stats returns current dataplane statistics.
	Stats() Stats

	// Supported reports whether XDP is available on this platform/kernel.
	Supported() bool
}

// NewDataplane creates a new XDP dataplane. Returns ErrNotSupported on
// platforms without XDP/libbpf support.
func NewDataplane() (Dataplane, error) {
	return newDataplane()
}

// ParseIP parses an IP address string for use in match values.
func ParseIP(s string) net.IP {
	return net.ParseIP(s)
}

// MatchIPValue formats an IP value for a match condition.
func MatchIPValue(ip net.IP) string {
	return ip.String()
}
