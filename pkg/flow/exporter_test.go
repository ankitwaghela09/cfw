package flow

import (
	"net"
	"testing"
	"time"
)

func TestFlowExporterConfig(t *testing.T) {
	config := Config{
		Enabled:        true,
		Collectors:     []string{"10.0.0.1:2055"},
		Format:         FormatIPFIX,
		ActiveTimeout:  60,
		InactiveTimeout: 15,
		SamplingRate:   1,
	}
	e := NewExporter(config)
	cfg := e.Config()
	if !cfg.Enabled || cfg.Format != FormatIPFIX || len(cfg.Collectors) != 1 {
		t.Fatal("config not applied correctly")
	}
}

func TestFlowExport(t *testing.T) {
	config := Config{Enabled: true, Collectors: []string{"127.0.0.1:9999"}}
	e := NewExporter(config)

	flow := Flow{
		SrcIP:         net.ParseIP("10.0.0.1"),
		DstIP:         net.ParseIP("10.0.0.2"),
		SrcPort:       12345,
		DstPort:       80,
		Protocol:      6,
		Packets:       100,
		Bytes:         5000,
		StartTime:     time.Now(),
		EndTime:       time.Now(),
		InputInterface:  "eth0",
		OutputInterface: "eth1",
	}

	// Export should not block or error even without collectors connected
	e.Export(flow)

	stats := e.Stats()
	if stats["collectors"] != 0 {
		t.Fatalf("expected 0 collectors, got %v", stats["collectors"])
	}
}

func TestFlowStats(t *testing.T) {
	e := NewExporter(Config{Enabled: false})
	stats := e.Stats()
	if stats["enabled"] != false {
		t.Fatal("expected enabled=false")
	}
}
