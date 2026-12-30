package compliance

import (
	"sync"
	"time"
)

// Framework is a compliance framework.
type Framework string

const (
	FrameworkPCI_DSS Framework = "pci_dss"
	FrameworkHIPAA   Framework = "hipaa"
	FrameworkGDPR    Framework = "gdpr"
)

// Control is a compliance control.
type Control struct {
	ID          string   `json:"id"`
	Framework   Framework `json:"framework"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Status      ControlStatus `json:"status"`
	LastChecked time.Time `json:"last_checked"`
}

// ControlStatus is the compliance status.
type ControlStatus string

const (
	ControlStatusCompliant   ControlStatus = "compliant"
	ControlStatusNonCompliant ControlStatus = "non_compliant"
	ControlStatusRemediating ControlStatus = "remediating"
	ControlStatusUnknown     ControlStatus = "unknown"
)

// Report is a compliance report.
type Report struct {
	ID         string         `json:"id"`
	Framework  Framework      `json:"framework"`
	Generated  time.Time      `json:"generated"`
	Controls   []*Control     `json:"controls"`
	Compliant  bool           `json:"compliant"`
}

// Config is the compliance configuration.
type Config struct {
	Enabled            bool     `json:"enabled"`
	Frameworks         []Framework `json:"frameworks"`
	RemediationAuto    bool     `json:"remediation_auto"`     // auto-remediate with approval
	ExportTarget       string   `json:"export_target"`        // s3, s3, local
	RetentionDays      int      `json:"retention_days"`       // default 365
}

// Manager is the compliance manager.
type Manager struct {
	mu      sync.RWMutex
	config  Config
	controls map[string]*Control
	reports  []*Report
}

// NewManager creates a compliance manager.
func NewManager(config Config) *Manager {
	return &Manager{
		config:   config,
		controls: make(map[string]*Control),
	}
}

// Config returns the current config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// UpdateConfig replaces the compliance configuration.
func (m *Manager) UpdateConfig(config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = config
}

// AddControl adds a compliance control.
func (m *Manager) AddControl(c *Control) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.controls[c.ID] = c
}

// UpdateControlStatus updates the status of a control.
func (m *Manager) UpdateControlStatus(id string, status ControlStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.controls[id]; ok {
		c.Status = status
		c.LastChecked = time.Now()
	}
}

// GetControl returns a control by ID.
func (m *Manager) GetControl(id string) (*Control, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.controls[id]
	return c, ok
}

// Controls returns all controls.
func (m *Manager) Controls() []*Control {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Control, 0, len(m.controls))
	for _, c := range m.controls {
		out = append(out, c)
	}
	return out
}

// GenerateReport generates a compliance report.
func (m *Manager) GenerateReport(framework Framework, id string) *Report {
	m.mu.RLock()
	defer m.mu.RUnlock()

	controls := make([]*Control, 0)
	compliant := true
	for _, c := range m.controls {
		if c.Framework == framework {
			controls = append(controls, c)
			if c.Status != ControlStatusCompliant {
				compliant = false
			}
		}
	}

	report := &Report{
		ID:         id,
		Framework:  framework,
		Generated:  time.Now(),
		Controls:   controls,
		Compliant:  compliant,
	}
	return report
}

// Reports returns all generated reports.
func (m *Manager) Reports() []*Report {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Report, len(m.reports))
	copy(out, m.reports)
	return out
}

// AddReport adds a generated report.
func (m *Manager) AddReport(r *Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reports = append(m.reports, r)
}
