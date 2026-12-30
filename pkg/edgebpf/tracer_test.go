package edgebpf

import (
	"testing"
	"time"
)

func TestTracerConfig(t *testing.T) {
	c := Config{
		Enabled:         true,
		KernelVersion:   "5.15.0",
		ProbeDir:        "/lib/modules/5.15.0/ebpf",
		MaxProbes:       100,
		BufferSize:      4096,
		ExportInterval:  10,
	}
	tracer := NewTracer(c)
	cfg := tracer.Config()
	if !cfg.Enabled || cfg.KernelVersion != "5.15.0" || cfg.MaxProbes != 100 {
		t.Fatal("config not applied correctly")
	}
}

func TestTracerAddProbe(t *testing.T) {
	tracer := NewTracer(Config{Enabled: true, MaxProbes: 10})

	p := &Probe{
		ID:      "probe-1",
		Name:    "tcp_connect",
		Type:    ProbeTypeKprobe,
		Target:  "tcp_connect",
		Enabled: true,
	}
	if err := tracer.AddProbe(p); err != nil {
		t.Fatalf("add probe: %v", err)
	}

	if len(tracer.Probes()) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(tracer.Probes()))
	}

	if err := tracer.AddProbe(p); err == nil {
		t.Fatal("expected error adding duplicate probe")
	}
}

func TestTracerAttachDetach(t *testing.T) {
	tracer := NewTracer(Config{Enabled: true, MaxProbes: 10})

	p := &Probe{
		ID:      "probe-1",
		Name:    "tcp_connect",
		Type:    ProbeTypeKprobe,
		Target:  "tcp_connect",
		Enabled: true,
	}
	if err := tracer.AddProbe(p); err != nil {
		t.Fatalf("add probe: %v", err)
	}

	if err := tracer.AttachProbe("probe-1"); err != nil {
		t.Fatalf("attach probe: %v", err)
	}

	probes := tracer.Probes()
	if len(probes) != 1 || !probes[0].Attached {
		t.Fatal("expected probe attached")
	}

	if err := tracer.DetachProbe("probe-1"); err != nil {
		t.Fatalf("detach probe: %v", err)
	}

	probes = tracer.Probes()
	if len(probes) != 1 || probes[0].Attached {
		t.Fatal("expected probe detached")
	}
}

func TestTracerProbeNotFound(t *testing.T) {
	tracer := NewTracer(Config{Enabled: true, MaxProbes: 10})

	if err := tracer.AttachProbe("nonexistent"); err == nil {
		t.Fatal("expected error attaching nonexistent probe")
	}
	if err := tracer.DetachProbe("nonexistent"); err == nil {
		t.Fatal("expected error detaching nonexistent probe")
	}
	if err := tracer.EnableProbe("nonexistent"); err == nil {
		t.Fatal("expected error enabling nonexistent probe")
	}
	if err := tracer.DisableProbe("nonexistent"); err == nil {
		t.Fatal("expected error disabling nonexistent probe")
	}
}

func TestTracerRecordEvent(t *testing.T) {
	tracer := NewTracer(Config{Enabled: true, MaxProbes: 10})

	event := TraceEvent{
		ID:        "event-1",
		ProbeID:   "probe-1",
		Timestamp: time.Now(),
		CPU:       0,
		PID:       1234,
		UID:       1000,
		Data:      map[string]interface{}{"bytes": 1500},
	}
	tracer.RecordEvent(event)

	events := tracer.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].ID != "event-1" || events[0].ProbeID != "probe-1" {
		t.Fatal("expected event-1 from probe-1")
	}
}
