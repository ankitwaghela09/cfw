package flow

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// Format is the flow export format.
type Format string

const (
	FormatNetflowv9 Format = "netflow_v9"
	FormatIPFIX     Format = "ipfix"
)

// Config is the flow exporter configuration.
type Config struct {
	Enabled        bool     `json:"enabled"`
	Collectors     []string `json:"collectors"`     // collector addresses (host:port)
	Format         Format   `json:"format"`         // netflow_v9 or ipfix
	ActiveTimeout  int      `json:"active_timeout"` // seconds
	InactiveTimeout int     `json:"inactive_timeout"` // seconds
	SamplingRate   int      `json:"sampling_rate"`   // 1 = no sampling
}

// Flow is a network flow record.
type Flow struct {
	SrcIP       net.IP    `json:"src_ip"`
	DstIP       net.IP    `json:"dst_ip"`
	SrcPort     uint16    `json:"src_port"`
	DstPort     uint16    `json:"dst_port"`
	Protocol    uint8     `json:"protocol"`
	Packets     uint64    `json:"packets"`
	Bytes       uint64    `json:"bytes"`
	StartTime   time.Time `json:"start_time"`
	EndTime     time.Time `json:"end_time"`
	InputInterface  string `json:"input_interface"`
	OutputInterface string `json:"output_interface"`
}

// Exporter exports flow records to collectors.
type Exporter struct {
	mu      sync.RWMutex
	config  Config
	collectors []*net.UDPConn
	flows   chan Flow
	stop    chan struct{}
	running bool
}

// NewExporter creates a flow exporter.
func NewExporter(config Config) *Exporter {
	return &Exporter{
		config:  config,
		flows:   make(chan Flow, 10000),
		stop:    make(chan struct{}),
	}
}

// Config returns the current config.
func (e *Exporter) Config() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config
}

// UpdateConfig replaces the exporter configuration.
func (e *Exporter) UpdateConfig(config Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.config = config
}

// Start starts the export loop.
func (e *Exporter) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return fmt.Errorf("flow exporter already running")
	}
	e.running = true

	// Connect to collectors
	for _, addr := range e.config.Collectors {
		conn, err := net.DialUDP("udp", nil, &net.UDPAddr{})
		if err != nil {
			return fmt.Errorf("connect to collector %s: %w", addr, err)
		}
		e.collectors = append(e.collectors, conn)
	}

	go e.exportLoop()
	return nil
}

// Stop stops the exporter.
func (e *Exporter) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running {
		return nil
	}
	close(e.stop)
	e.running = false
	for _, c := range e.collectors {
		c.Close()
	}
	e.collectors = nil
	return nil
}

// Export sends a flow record for export.
func (e *Exporter) Export(flow Flow) {
	e.mu.RLock()
	running := e.running
	flows := e.flows
	e.mu.RUnlock()

	if !running {
		return
	}
	select {
	case flows <- flow:
	default:
		// Queue full - drop newest (ADR 0016)
	}
}

// exportLoop sends flows to collectors.
func (e *Exporter) exportLoop() {
	ticker := time.NewTicker(time.Duration(e.config.ActiveTimeout) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case flow := <-e.flows:
			e.sendFlow(flow)
		case <-e.stop:
			return
		case <-ticker.C:
			// Export any pending flows (handled by channel)
		}
	}
}

// sendFlow sends a flow to all collectors.
func (e *Exporter) sendFlow(flow Flow) {
	e.mu.RLock()
	collectors := make([]*net.UDPConn, len(e.collectors))
	copy(collectors, e.collectors)
	e.mu.RUnlock()

	// Serialize flow to NetFlow v9 / IPFIX template (simplified)
	data := e.serialize(flow)
	for _, c := range collectors {
		c.Write(data) // nolint:errcheck
	}
}

// serialize converts a flow to NetFlow/IPFIX bytes (simplified template).
func (e *Exporter) serialize(flow Flow) []byte {
	// Simplified serialization - production would use proper NetFlow v9/IPFIX templates
	return []byte(fmt.Sprintf("%s:%d->%s:%d proto=%d bytes=%d packets=%d\n",
		flow.SrcIP, flow.SrcPort, flow.DstIP, flow.DstPort,
		flow.Protocol, flow.Bytes, flow.Packets))
}

// Stats returns exporter statistics.
func (e *Exporter) Stats() map[string]interface{} {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return map[string]interface{}{
		"enabled":     e.config.Enabled,
		"collectors":  len(e.collectors),
		"format":      e.config.Format,
		"running":     e.running,
	}
}

var _ = time.Second
