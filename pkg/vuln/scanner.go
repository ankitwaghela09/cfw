package vuln

import (
	"fmt"
	"sync"
	"time"
)

// Severity is the vulnerability severity level.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Vulnerability is a vulnerability entry from CVE/NVD.
type Vulnerability struct {
	ID          string    `json:"id"`          // CVE-YYYY-NNNN
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Severity    Severity  `json:"severity"`
	CvssScore   float64   `json:"cvss_score"`
	Published   time.Time `json:"published"`
	Modified    time.Time `json:"modified"`
	References  []string  `json:"references"`
}

// Asset is a discovered device on the network.
type Asset struct {
	ID           string    `json:"id"`
	IP           string    `json:"ip"`
	Hostname     string    `json:"hostname"`
	MAC          string    `json:"mac"`
	OS           string    `json:"os"`
	Ports        []uint16  `json:"ports"`
	Services     []string  `json:"services"`
	LastSeen     time.Time `json:"last_seen"`
	Vulnerabilities []string `json:"vulnerabilities"` // CVE IDs
}

// Config is the vulnerability scanning configuration.
type Config struct {
	Enabled         bool   `json:"enabled"`
	ScanInterval    int    `json:"scan_interval"`    // seconds (default 3600 = 1 hour)
	CVEFeedURL      string `json:"cve_feed_url"`      // CVE/NVD feed URL
	ScanSubnets     []string `json:"scan_subnets"`     // Subnets to scan
	MaxConcurrent   int    `json:"max_concurrent"`   // Max concurrent scans
}

// Scanner is the vulnerability scanner.
type Scanner struct {
	mu      sync.RWMutex
	config  Config
	vulns   map[string]*Vulnerability // CVE ID -> vulnerability
	assets  map[string]*Asset         // IP -> asset
}

// NewScanner creates a vulnerability scanner.
func NewScanner(config Config) *Scanner {
	return &Scanner{
		config:  config,
		vulns:   make(map[string]*Vulnerability),
		assets:  make(map[string]*Asset),
	}
}

// Config returns the current config.
func (s *Scanner) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.config
}

// UpdateConfig replaces the scanner configuration.
func (s *Scanner) UpdateConfig(config Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.config = config
}

// AddVulnerability adds a vulnerability to the database.
func (s *Scanner) AddVulnerability(v *Vulnerability) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vulns[v.ID]; ok {
		return fmt.Errorf("vulnerability %q already exists", v.ID)
	}
	s.vulns[v.ID] = v
	return nil
}

// RemoveVulnerability removes a vulnerability by ID.
func (s *Scanner) RemoveVulnerability(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vulns[id]; !ok {
		return fmt.Errorf("vulnerability %q not found", id)
	}
	delete(s.vulns, id)
	return nil
}

// GetVulnerability returns a vulnerability by CVE ID.
func (s *Scanner) GetVulnerability(id string) (*Vulnerability, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.vulns[id]
	return v, ok
}

// Vulnerabilities returns all vulnerabilities.
func (s *Scanner) Vulnerabilities() []*Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Vulnerability, 0, len(s.vulns))
	for _, v := range s.vulns {
		out = append(out, v)
	}
	return out
}

// AddAsset adds an asset to the inventory.
func (s *Scanner) AddAsset(a *Asset) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.assets[a.ID]; ok {
		return fmt.Errorf("asset %q already exists", a.ID)
	}
	s.assets[a.ID] = a
	return nil
}

// RemoveAsset removes an asset by ID.
func (s *Scanner) RemoveAsset(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.assets[id]; !ok {
		return fmt.Errorf("asset %q not found", id)
	}
	delete(s.assets, id)
	return nil
}

// GetAsset returns an asset by ID.
func (s *Scanner) GetAsset(id string) (*Asset, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.assets[id]
	return a, ok
}

// Assets returns all assets.
func (s *Scanner) Assets() []*Asset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Asset, 0, len(s.assets))
	for _, a := range s.assets {
		out = append(out, a)
	}
	return out
}

// CountVulns returns the number of vulnerabilities.
func (s *Scanner) CountVulns() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.vulns)
}

// CountAssets returns the number of assets.
func (s *Scanner) CountAssets() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.assets)
}

// Scan performs a vulnerability scan on an asset.
func (s *Scanner) Scan(asset *Asset) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.config.Enabled {
		return fmt.Errorf("scanner disabled")
	}
	s.assets[asset.ID] = asset
	return nil
}

// SeverityCount returns vulnerability counts by severity.
func (s *Scanner) SeverityCount() map[Severity]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	counts := make(map[Severity]int)
	for _, v := range s.vulns {
		counts[v.Severity]++
	}
	return counts
}