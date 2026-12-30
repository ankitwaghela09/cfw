package enforcement

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

// Mode is the operating mode of the enforcement point.
type Mode string

const (
	ModeManaged    Mode = "managed"    // managed by control plane
	ModeStandalone Mode = "standalone" // standalone operation
)

// Config is the enforcement point configuration.
type Config struct {
	Enabled            bool   `json:"enabled"`
	Mode               Mode   `json:"mode"`               // managed or standalone
	ControlPlaneURL    string `json:"control_plane_url"`   // central control plane URL
	DeviceID           string `json:"device_id"`          // unique device identifier
	DeviceCert         string `json:"device_cert"`        // device certificate path
	DeviceKey          string `json:"device_key"`         // device private key path
	HeartbeatInterval  int    `json:"heartbeat_interval"` // seconds (default 10)
	HeartbeatTimeout   int    `json:"heartbeat_timeout"`  // seconds (default 30)
	DisklessBoot       bool   `json:"diskless_boot"`      // PXE diskless boot
	ZeroTouchProvision bool   `json:"zero_touch_provision"` // auto-register on first boot
}

// EnforcementPoint represents an enforcement point in the control plane's view.
type EnforcementPoint struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Location       string    `json:"location"`
	Status         string    `json:"status"`            // online, offline, degraded
	Version        string    `json:"version"`
	LastHeartbeat  time.Time `json:"last_heartbeat"`
	FirmwareVersion string   `json:"firmware_version"`
	CPUUsage       float64   `json:"cpu_usage"`
	MemoryUsage    float64   `json:"memory_usage"`
	DiskUsage      float64   `json:"disk_usage"`
}

// Heartbeat is the heartbeat message sent by enforcement point to control plane.
type Heartbeat struct {
	DeviceID      string    `json:"device_id"`
	Timestamp     time.Time `json:"timestamp"`
	Status        string    `json:"status"`
	CPUUsage      float64   `json:"cpu_usage"`
	MemoryUsage   float64   `json:"memory_usage"`
	DiskUsage     float64   `json:"disk_usage"`
	UptimeSeconds uint64    `json:"uptime_seconds"`
	Version       string    `json:"version"`
}

// ConfigResponse is the configuration response from control plane.
type ConfigResponse struct {
	Version      string            `json:"version"`
	Policies     []byte            `json:"policies"`     // encrypted firewall policies
	Rules        []byte            `json:"rules"`        // firewall rules
	NAT          []byte            `json:"nat"`          // NAT configuration
	VPN          []byte            `json:"vpn"`          // VPN configuration
	Certificates []byte            `json:"certificates"` // SSL/TLS certificates
	Metadata     map[string]string `json:"metadata"`     // additional metadata
}

// FirmwareUpdate is a firmware update from control plane.
type FirmwareUpdate struct {
	Version   string `json:"version"`
	URL       string `json:"url"`         // download URL
	Checksum  string `json:"checksum"`    // SHA256 checksum
	Size      int64  `json:"size"`        // file size in bytes
	Critical  bool   `json:"critical"`    // critical security update
	Rollback  bool   `json:"rollback"`    // allow rollback on failure
}

// Agent is the enforcement point agent.
type Agent struct {
	mu        sync.RWMutex
	config    Config
	status    string
	statusTime time.Time
	uptime    time.Time
	client    *http.Client
	tlsConfig *tls.Config
}

// NewAgent creates an enforcement point agent.
func NewAgent(config Config) *Agent {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: false,
	}

	if config.DeviceCert != "" && config.DeviceKey != "" {
		cert, err := tls.LoadX509KeyPair(config.DeviceCert, config.DeviceKey)
		if err == nil {
			tlsConfig.Certificates = []tls.Certificate{cert}
		}
	}

	if config.DeviceCert != "" {
		caCert, err := os.ReadFile(config.DeviceCert)
		if err == nil {
			caPool := x509.NewCertPool()
			caPool.AppendCertsFromPEM(caCert)
			tlsConfig.RootCAs = caPool
		}
	}

	return &Agent{
		config:     config,
		status:     "initializing",
		statusTime: time.Now(),
		uptime:     time.Now(),
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsConfig,
			},
		},
		tlsConfig: tlsConfig,
	}
}

// Status returns the current enforcement point status.
func (e *Agent) Status() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.status
}

// Config returns the enforcement point configuration.
func (e *Agent) Config() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config
}

// Start starts the enforcement point agent - begins heartbeat loop.
// Blocks until stopCh is closed.
func (e *Agent) Start(stopCh <-chan struct{}) error {
	e.mu.Lock()
	e.status = "online"
	e.statusTime = time.Now()
	e.mu.Unlock()

	ticker := time.NewTicker(time.Duration(e.config.HeartbeatInterval) * time.Second)
	defer ticker.Stop()

	// Send initial heartbeat immediately
	_ = e.sendHeartbeat()

	for {
		select {
		case <-ticker.C:
			_ = e.sendHeartbeat()
		case <-stopCh:
			e.mu.Lock()
			e.status = "offline"
			e.mu.Unlock()
			return nil
		}
	}
}

// sendHeartbeat sends a heartbeat to the control plane.
func (e *Agent) sendHeartbeat() error {
	e.mu.RLock()
	hb := Heartbeat{
		DeviceID:      e.config.DeviceID,
		Timestamp:     time.Now(),
		Status:        e.status,
		CPUUsage:      0,    // placeholder - real implementation reads from /proc
		MemoryUsage:   0,
		DiskUsage:     0,
		UptimeSeconds: uint64(time.Since(e.uptime).Seconds()),
		Version:       "1.0.0",
	}
	e.mu.RUnlock()

	body, err := json.Marshal(hb)
	if err != nil {
		return fmt.Errorf("marshal heartbeat: %w", err)
	}

	url := e.config.ControlPlaneURL + "/api/v1/enforcement/" + e.config.DeviceID + "/heartbeat"
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create heartbeat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("send heartbeat: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("heartbeat returned %d", resp.StatusCode)
	}

	return nil
}

// SyncConfig pulls configuration from the control plane.
func (e *Agent) SyncConfig() (*ConfigResponse, error) {
	e.mu.RLock()
	config := e.config
	e.mu.RUnlock()

	url := config.ControlPlaneURL + "/api/v1/enforcement/" + config.DeviceID + "/config"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("create config request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sync config: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sync config returned %d", resp.StatusCode)
	}

	var cr ConfigResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("decode config response: %w", err)
	}

	return &cr, nil
}

// CheckFirmwareUpdate checks if a firmware update is available.
func (e *Agent) CheckFirmwareUpdate() (*FirmwareUpdate, error) {
	e.mu.RLock()
	config := e.config
	e.mu.RUnlock()

	url := config.ControlPlaneURL + "/api/v1/enforcement/" + config.DeviceID + "/firmware"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("create firmware request: %w", err)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("check firmware: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil // no update available
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("firmware check returned %d", resp.StatusCode)
	}

	var fu FirmwareUpdate
	if err := json.NewDecoder(resp.Body).Decode(&fu); err != nil {
		return nil, fmt.Errorf("decode firmware response: %w", err)
	}

	return &fu, nil
}

// IsZeroTouchEnabled returns whether zero-touch provisioning is enabled.
func (e *Agent) IsZeroTouchEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.ZeroTouchProvision
}

// IsDisklessBoot returns whether diskless boot is enabled.
func (e *Agent) IsDisklessBoot() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.DisklessBoot
}
