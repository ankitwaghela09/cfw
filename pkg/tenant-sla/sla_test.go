package tenant_sla

import (
	"testing"
	"time"
)

func TestSLAAddRemove(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	sla := &SLA{
		TenantID:      "tenant-1",
		Name:          "Customer A",
		UptimeTarget:  0.999,
		ThroughputMin: 100.0,
		PacketLossMax: 0.1,
		LatencyMax:    50.0,
		Enabled:       true,
	}
	if err := m.AddSLA(sla); err != nil {
		t.Fatalf("add SLA: %v", err)
	}

	if err := m.AddSLA(sla); err == nil {
		t.Fatal("expected error adding duplicate SLA")
	}

	if err := m.RemoveSLA("tenant-1"); err != nil {
		t.Fatalf("remove SLA: %v", err)
	}
	if err := m.RemoveSLA("tenant-1"); err == nil {
		t.Fatal("expected error removing non-existent SLA")
	}
}

func TestSLAGetAndList(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	sla1 := &SLA{
		TenantID:      "tenant-1",
		Name:          "Customer A",
		UptimeTarget:  0.999,
		ThroughputMin: 100.0,
		PacketLossMax: 0.1,
		LatencyMax:    50.0,
		Enabled:       true,
	}
	sla2 := &SLA{
		TenantID:      "tenant-2",
		Name:          "Customer B",
		UptimeTarget:  0.99,
		ThroughputMin: 50.0,
		PacketLossMax: 0.5,
		LatencyMax:    100.0,
		Enabled:       true,
	}
	m.AddSLA(sla1)
	m.AddSLA(sla2)

	slas := m.SLAs()
	if len(slas) != 2 {
		t.Fatalf("expected 2 SLAs, got %d", len(slas))
	}

	sla, ok := m.GetSLA("tenant-1")
	if !ok || sla.Name != "Customer A" {
		t.Fatal("expected SLA tenant-1 Customer A")
	}
	if _, ok := m.GetSLA("tenant-3"); ok {
		t.Fatal("expected not found for tenant-3")
	}
}

func TestSLAEvaluateCompliant(t *testing.T) {
	m := NewManager(Config{Enabled: true})
	m.AddSLA(&SLA{
		TenantID:      "tenant-1",
		Name:          "Customer A",
		UptimeTarget:  0.999,
		ThroughputMin: 100.0,
		PacketLossMax: 0.1,
		LatencyMax:    50.0,
		Enabled:       true,
	})

	// Compliant measurement
	m.RecordMetric(Measurement{
		TenantID:   "tenant-1",
		Metric:     MetricUptime,
		Value:      0.9995,
		Timestamp:  time.Now(),
		Interface:  "eth0",
	})
	m.RecordMetric(Measurement{
		TenantID:   "tenant-1",
		Metric:     MetricThroughput,
		Value:      150.0,
		Timestamp:  time.Now(),
		Interface:  "eth0",
	})
	m.RecordMetric(Measurement{
		TenantID:   "tenant-1",
		Metric:     MetricPacketLoss,
		Value:      0.05,
		Timestamp:  time.Now(),
		Interface:  "eth0",
	})
	m.RecordMetric(Measurement{
		TenantID:   "tenant-1",
		Metric:     MetricLatency,
		Value:      30.0,
		Timestamp:  time.Now(),
		Interface:  "eth0",
	})

	compliance := m.Compliance("tenant-1")
	if compliance != 100.0 {
		t.Fatalf("expected 100%% compliance, got %.2f%%", compliance)
	}

	violations := m.Violations()
	if len(violations) != 0 {
		t.Fatalf("expected 0 violations, got %d", len(violations))
	}
}

func TestSLAEvaluateNonCompliant(t *testing.T) {
	m := NewManager(Config{Enabled: true})
	m.AddSLA(&SLA{
		TenantID:      "tenant-1",
		Name:          "Customer A",
		UptimeTarget:  0.999,
		ThroughputMin: 100.0,
		PacketLossMax: 0.1,
		LatencyMax:    50.0,
		Enabled:       true,
	})

	// Non-compliant measurement (uptime below target)
	m.RecordMetric(Measurement{
		TenantID:   "tenant-1",
		Metric:     MetricUptime,
		Value:      0.95,
		Timestamp:  time.Now(),
		Interface:  "eth0",
	})

	compliance := m.Compliance("tenant-1")
	if compliance != 0.0 {
		t.Fatalf("expected 0%% compliance, got %.2f%%", compliance)
	}

	violations := m.Violations()
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(violations))
	}
	if violations[0].TenantID != "tenant-1" || violations[0].Metric != MetricUptime {
		t.Fatal("expected violation for tenant-1 uptime")
	}
	if violations[0].Value != 0.95 || violations[0].Threshold != 0.999 {
		t.Fatalf("expected violation value 0.95 threshold 0.999, got value %v threshold %v", violations[0].Value, violations[0].Threshold)
	}
}

func TestSLANoSLA(t *testing.T) {
	m := NewManager(Config{Enabled: true})

	compliance := m.Compliance("tenant-1")
	if compliance != 0.0 {
		t.Fatalf("expected 0%% compliance for no SLA, got %.2f%%", compliance)
	}

	violations := m.Violations()
	if len(violations) != 0 {
		t.Fatalf("expected 0 violations with no SLA, got %d", len(violations))
	}
}
