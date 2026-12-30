package antivirus

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
)

// ScanResult is the result of scanning a file or content.
type ScanResult struct {
	Infected   bool   `json:"infected"`
	VirusName  string `json:"virus_name,omitempty"`
	ThreatType string `json:"threat_type,omitempty"` // virus, trojan, malware, etc.
	FilePath   string `json:"file_path,omitempty"`
	FileSize   int64  `json:"file_size"`
	FileHash   string `json:"file_hash"`   // SHA-256 of scanned content
	ScanTime   string `json:"scan_time"`   // ISO 8601 timestamp
}

// Signature is a virus signature definition.
type Signature struct {
	ID       string   `json:"id"`         // ClamAV signature ID
	Name     string   `json:"name"`       // Virus name
	Type     string   `json:"type"`       // virus, trojan, malware, etc.
	MD5      string   `json:"md5"`        // MD5 hash of the malicious content
	Offset   int      `json:"offset"`     // Byte offset within file
	Length   int      `json:"length"`     // Length of malicious content
	Pattern  []byte   `json:"pattern"`    // Byte pattern to match
	Enabled  bool     `json:"enabled"`    // Signature enabled/disabled
}

// Config is the antivirus scanner configuration.
type Config struct {
	Enabled         bool   `json:"enabled"`
	ClamDEnabled    bool   `json:"clamd_enabled"`     // Use ClamAV daemon
	ClamDSocket     string `json:"clamd_socket"`      // ClamD socket path
	ClamDHost       string `json:"clamd_host"`        // ClamD host (network mode)
	ClamDPort       int    `json:"clamd_port"`        // ClamD port
	SignatureDBPath string `json:"signature_db_path"` // Path to custom signature database
	MaxFileSize     int64  `json:"max_file_size"`     // Maximum file size to scan (bytes)
	UpdateInterval  int    `json:"update_interval"`   // Signature update interval (seconds, default 3600)
}

// Scanner is the antivirus scanner.
type Scanner struct {
	mu      sync.RWMutex
	config  Config
	sigs    map[string]*Signature // signature ID -> signature
	md5Map  map[string]*Signature // MD5 hash -> signature
	patterns []*Signature         // patterns for scanning
}

// NewScanner creates an antivirus scanner.
func NewScanner(config Config) *Scanner {
	return &Scanner{
		config: Config{
			Enabled:         config.Enabled,
			ClamDEnabled:    config.ClamDEnabled,
			ClamDSocket:     config.ClamDSocket,
			ClamDHost:       config.ClamDHost,
			ClamDPort:       config.ClamDPort,
			SignatureDBPath: config.SignatureDBPath,
			MaxFileSize:     config.MaxFileSize,
			UpdateInterval:  config.UpdateInterval,
		},
		sigs:    make(map[string]*Signature),
		md5Map:  make(map[string]*Signature),
		patterns: make([]*Signature, 0),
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

// LoadSignatures loads virus signatures from the signature database file.
// Format: MD5:NAME:TYPE (one per line, comments start with #)
func (s *Scanner) LoadSignatures(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if path == "" {
		return nil // No signature file configured
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read signature database: %w", err)
	}

	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue // Skip malformed lines
		}

		sig := &Signature{
			ID:       fmt.Sprintf("sig-%d", i),
			MD5:      parts[0],
			Name:     parts[1],
			Type:     parts[2],
			Enabled:  true,
		}

		s.sigs[sig.ID] = sig
		s.md5Map[sig.MD5] = sig
	}

	return nil
}

// AddSignature adds a signature manually.
func (s *Scanner) AddSignature(sig *Signature) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if sig.ID == "" {
		sig.ID = fmt.Sprintf("sig-%d", len(s.sigs))
	}

	s.sigs[sig.ID] = sig
	if sig.MD5 != "" {
		s.md5Map[sig.MD5] = sig
	}
	if len(sig.Pattern) > 0 {
		s.patterns = append(s.patterns, sig)
	}

	return nil
}

// RemoveSignature removes a signature by ID.
func (s *Scanner) RemoveSignature(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sig, ok := s.sigs[id]
	if !ok {
		return fmt.Errorf("signature %q not found", id)
	}

	delete(s.sigs, id)
	if sig.MD5 != "" {
		delete(s.md5Map, sig.MD5)
	}

	// Rebuild patterns slice
	newPatterns := make([]*Signature, 0, len(s.patterns))
	for _, p := range s.patterns {
		if p.ID != id {
			newPatterns = append(newPatterns, p)
		}
	}
	s.patterns = newPatterns

	return nil
}

// EnableRule enables or disables a signature.
func (s *Scanner) EnableRule(id string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sig, ok := s.sigs[id]
	if !ok {
		return fmt.Errorf("signature %q not found", id)
	}

	sig.Enabled = enabled
	return nil
}

// Rules returns all signature rules.
func (s *Scanner) Rules() []*Signature {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Signature, 0, len(s.sigs))
	for _, sig := range s.sigs {
		out = append(out, sig)
	}
	return out
}

// ScanFile scans a file for viruses.
func (s *Scanner) ScanFile(path string) (*ScanResult, error) {
	s.mu.RLock()
	if !s.config.Enabled {
		s.mu.RUnlock()
		return &ScanResult{
			Infected:  false,
			FilePath:  path,
		}, nil
	}
	s.mu.RUnlock()

	// Read file
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}

	return s.ScanData(data, path)
}

// ScanData scans raw data for viruses.
func (s *Scanner) ScanData(data []byte, filePath string) (*ScanResult, error) {
	s.mu.RLock()
	if !s.config.Enabled {
		s.mu.RUnlock()
		return &ScanResult{
			Infected:  false,
			FilePath:  filePath,
			FileSize:  int64(len(data)),
			FileHash:  hashData(data),
		}, nil
	}
	config := s.config
	s.mu.RUnlock()

	if int64(len(data)) > config.MaxFileSize && config.MaxFileSize > 0 {
		return &ScanResult{
			Infected:  false,
			FilePath:  filePath,
			FileSize:  int64(len(data)),
			FileHash:  hashData(data),
		}, nil
	}

	// Compute hash
	dataHash := hashData(data)

	// Check MD5 hash against signatures
	s.mu.RLock()
	sig, md5Found := s.md5Map[dataHash]
	s.mu.RUnlock()

	if md5Found && sig.Enabled {
		return &ScanResult{
			Infected:   true,
			VirusName:  sig.Name,
			ThreatType: sig.Type,
			FilePath:   filePath,
			FileSize:   int64(len(data)),
			FileHash:   dataHash,
		}, nil
	}

	// Pattern matching
	s.mu.RLock()
	patterns := make([]*Signature, len(s.patterns))
	copy(patterns, s.patterns)
	s.mu.RUnlock()

	for _, sig := range patterns {
		if !sig.Enabled {
			continue
		}
		if bytesContains(data, sig.Pattern) {
			return &ScanResult{
				Infected:   true,
				VirusName:  sig.Name,
				ThreatType: sig.Type,
				FilePath:   filePath,
				FileSize:   int64(len(data)),
				FileHash:   dataHash,
			}, nil
		}
	}

	return &ScanResult{
		Infected:  false,
		FilePath:  filePath,
		FileSize:  int64(len(data)),
		FileHash:   dataHash,
	}, nil
}

// hashData computes SHA-256 hash of data.
func hashData(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// bytesContains checks if data contains the pattern.
func bytesContains(data, pattern []byte) bool {
	if len(pattern) == 0 {
		return true
	}
	if len(data) < len(pattern) {
		return false
	}
	for i := 0; i <= len(data)-len(pattern); i++ {
		match := true
		for j := 0; j < len(pattern); j++ {
			if data[i+j] != pattern[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// CountRules returns the number of loaded signatures.
func (s *Scanner) CountRules() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sigs)
}