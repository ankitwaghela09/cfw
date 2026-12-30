package edgebpf

import (
	"fmt"
	"sync"
	"time"
)

// ProbeType is the type of eBPF probe.
type ProbeType string

const (
	ProbeTypeKprobe    ProbeType = "kprobe"
	ProbeTypeTracepoint ProbeType = "tracepoint"
	ProbeTypeXDP       ProbeType = "xdp"
	ProbeTypeSocketFilter ProbeType = "socket_filter"
)

// Probe is an eBPF probe definition.
type Probe struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Type     ProbeType  `json:"type"`
	Target   string     `json:"target"`    // kernel function or tracepoint name
	Enabled  bool       `json:"enabled"`
	Attached bool       `json:"attached"`  // currently attached to kernel
}

// Config is the eBPF observability configuration.
type Config struct {
	Enabled         bool   `json:"enabled"`
	KernelVersion   string `json:"kernel_version"`   // must be 5.10+
	ProbeDir        string `json:"probe_dir"`        // directory containing eBPF bytecode
	MaxProbes       int    `json:"max_probes"`       // maximum concurrent probes
	BufferSize      int    `json:"buffer_size"`      // perf buffer size in KB
	ExportInterval  int    `json:"export_interval"`  // seconds between metric exports
}

// TraceEvent is an eBPF trace event.
type TraceEvent struct {
	ID        string                 `json:"id"`
	ProbeID   string                 `json:"probe_id"`
	Timestamp time.Time              `json:"timestamp"`
	CPU       uint32                 `json:"cpu"`
	PID       uint32                 `json:"pid"`
	UID       uint32                 `json:"uid"`
	Data      map[string]interface{} `json:"data"`
}

// Tracer is the eBPF observability tracer.
type Tracer struct {
	mu      sync.RWMutex
	config  Config
	probes  map[string]*Probe
	events  []TraceEvent
	maxEvents int
}

// NewTracer creates an eBPF tracer.
func NewTracer(config Config) *Tracer {
	return &Tracer{
		config:    config,
		probes:    make(map[string]*Probe),
		events:    make([]TraceEvent, 0),
		maxEvents: 10000,
	}
}

// Config returns the current config.
func (t *Tracer) Config() Config {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.config
}

// UpdateConfig replaces the tracer configuration.
func (t *Tracer) UpdateConfig(config Config) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.config = config
}

// AddProbe adds an eBPF probe.
func (t *Tracer) AddProbe(probe *Probe) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.probes[probe.ID]; ok {
		return fmt.Errorf("probe %q already exists", probe.ID)
	}

	if len(t.probes) >= t.config.MaxProbes {
		return fmt.Errorf("maximum probe count %d reached", t.config.MaxProbes)
	}

	t.probes[probe.ID] = probe
	return nil
}

// RemoveProbe removes a probe by ID.
func (t *Tracer) RemoveProbe(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.probes[id]; !ok {
		return fmt.Errorf("probe %q not found", id)
	}
	delete(t.probes, id)
	return nil
}

// EnableProbe enables a probe.
func (t *Tracer) EnableProbe(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.probes[id]
	if !ok {
		return fmt.Errorf("probe %q not found", id)
	}
	p.Enabled = true
	return nil
}

// DisableProbe disables a probe.
func (t *Tracer) DisableProbe(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.probes[id]
	if !ok {
		return fmt.Errorf("probe %q not found", id)
	}
	p.Enabled = false
	p.Attached = false
	return nil
}

// AttachProbe simulates attaching a probe to the kernel.
func (t *Tracer) AttachProbe(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.probes[id]
	if !ok {
		return fmt.Errorf("probe %q not found", id)
	}
	if !p.Enabled {
		return fmt.Errorf("probe %q not enabled", id)
	}
	p.Attached = true
	return nil
}

// DetachProbe detaches a probe from the kernel.
func (t *Tracer) DetachProbe(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.probes[id]
	if !ok {
		return fmt.Errorf("probe %q not found", id)
	}
	p.Attached = false
	return nil
}

// Probes returns all probes.
func (t *Tracer) Probes() []*Probe {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*Probe, 0, len(t.probes))
	for _, p := range t.probes {
		out = append(out, p)
	}
	return out
}

// RecordEvent records a trace event.
func (t *Tracer) RecordEvent(event TraceEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, event)
	if len(t.events) > t.maxEvents {
		t.events = t.events[len(t.events)-t.maxEvents:]
	}
}

// Events returns recent trace events.
func (t *Tracer) Events() []TraceEvent {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]TraceEvent, len(t.events))
	copy(out, t.events)
	return out
}

// IsSupported returns whether eBPF is supported on this kernel.
func (t *Tracer) IsSupported() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.config.Enabled
}
