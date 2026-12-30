package tenant_sla

import (
	"fmt"
	"sync"
	"time"
)

// MetricType is the type of SLA metric.
type MetricType string

const (
	MetricUptime     MetricType = "uptime"
	MetricThroughput MetricType = "throughput"
	MetricPacketLoss MetricType = "packet_loss"
	MetricLatency    MetricType = "latency"
)

// SLA is a service level agreement for a tenant.
type SLA struct {
	TenantID       string                 `json:"tenant_id"`
	Name           string                 `json:"name"`
	UptimeTarget   float64                `json:"uptime_target"`     // e.g. 0.999 (99.9%)
	ThroughputMin  float64                `json:"throughput_min"`    // minimum throughput in Mbps
	PacketLossMax  float64                `json:"packet_loss_max"`   // max packet loss percentage
	LatencyMax     float64                `json:"latency_max"`       // max latency in ms
	Enabled        bool                   `json:"enabled"`
}

// Measurement is a single SLA measurement.
type Measurement struct {
	TenantID   string                 `json:"tenant_id"`
	Metric     MetricType             `json:"metric"`
	Value      float64                `json:"value"`
	Timestamp  time.Time              `json:"timestamp"`
	Interface  string                 `json:"interface"`         // network interface
}

// Violation is an SLA violation.
type Violation struct {
	TenantID   string                 `json:"tenant_id"`
	Metric     MetricType             `json:"metric"`
	Value      float64                `json:"value"`
	Threshold  float64                `json:"threshold"`
	Timestamp  time.Time              `json:"timestamp"`
	Interface  string                 `json:"interface"`
}

// Config is the SLA configuration.
type Config struct {
	Enabled            bool     `json:"enabled"`
	EvaluationInterval int      `json:"evaluation_interval"` // seconds (default 60)
	RetentionDays      int      `json:"retention_days"`      // default 30
	AlertOnViolation   bool     `json:"alert_on_violation"`  // alert on SLA violation
}

// Manager is the SLA manager.
type Manager struct {
	mu      sync.RWMutex
	config  Config
	slas    map[string]*SLA
	metrics map[string][]Measurement
	violations []*Violation
}

// NewManager creates an SLA manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:     config,
		slas:       make(map[string]*SLA),
		metrics:    make(map[string][]Measurement),
		violations: make([]*Violation, 0),
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the SLA configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// AddSLA adds an SLA for a tenant.
func (m *Manager) AddSLA(sla *SLA) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.slas[sla.TenantID]; ok {
		return fmt.Errorf("SLA for tenant %q already exists", sla.TenantID)
	}

	m.slas[sla.TenantID] = sla
	return nil
}

// RemoveSLA removes an SLA by tenant ID.
func (m *Manager) RemoveSLA(tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.slas[tenantID]; !ok {
		return fmt.Errorf("SLA for tenant %q not found", tenantID)
	}

	delete(m.slas, tenantID)
	return nil
}

// GetSLA returns an SLA by tenant ID.
func (m *Manager) GetSLA(tenantID string) (*SLA, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sla, ok := m.slas[tenantID]
	return sla, ok
}

// SLAs returns all SLAs.
func (m *Manager) SLAs() []*SLA {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*SLA, 0, len(m.slas))
	for _, sla := range m.slas {
		out = append(out, sla)
	}
	return out
}

// RecordMetric records a metric measurement for a tenant.
func (m *Manager) RecordMetric(measurement Measurement) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sla, ok := m.slas[measurement.TenantID]
	if !ok {
		return fmt.Errorf("no SLA for tenant %q", measurement.TenantID)
	}

	if !sla.Enabled {
		return nil // SLA disabled, no checking
	}

	// Check for violation
	violated, threshold := m.checkViolation(measurement, sla)
	if violated {
		violation := &Violation{
			TenantID:   measurement.TenantID,
			Metric:     measurement.Metric,
			Value:      measurement.Value,
			Threshold:  threshold,
			Timestamp:  measurement.Timestamp,
			Interface:  measurement.Interface,
		}
		m.violations = append(m.violations, violation)
	}

	// Store measurement
	m.metrics[measurement.TenantID] = append(m.metrics[measurement.TenantID], measurement)

	return nil
}

// checkViolation checks if a measurement violates the SLA.
func (m *Manager) checkViolation(measurement Measurement, sla *SLA) (bool, float64) {
	switch measurement.Metric {
	case MetricUptime:
		if measurement.Value < sla.UptimeTarget {
			return true, sla.UptimeTarget
		}
	case MetricThroughput:
		if measurement.Value < sla.ThroughputMin {
			return true, sla.ThroughputMin
		}
	case MetricPacketLoss:
		if measurement.Value > sla.PacketLossMax {
			return true, sla.PacketLossMax
		}
	case MetricLatency:
		if measurement.Value > sla.LatencyMax {
			return true, sla.LatencyMax
		}
	}
	return false, 0
}

// Violations returns all SLA violations.
func (m *Manager) Violations() []*Violation {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Violation, len(m.violations))
	copy(out, m.violations)
	return out
}

// Metrics returns metrics for a tenant.
func (m *Manager) Metrics(tenantID string) []Measurement {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Measurement, 0, len(m.metrics[tenantID]))
	out = append(out, m.metrics[tenantID]...)
	return out
}

// Compliance returns the compliance percentage for a tenant.
func (m *Manager) Compliance(tenantID string) float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sla, ok := m.slas[tenantID]
	if !ok {
		return 0
	}

	metrics := m.metrics[tenantID]
	if len(metrics) == 0 {
		return 100.0 // no measurements, assume compliant
	}

	compliant := 0
	for _, metric := range metrics {
		violated, _ := m.checkViolation(metric, sla)
		if !violated {
			compliant++
		}
	}

	return float64(compliant) / float64(len(metrics)) * 100.0
}
