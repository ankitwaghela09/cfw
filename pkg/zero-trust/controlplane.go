package zero_trust

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// Mode is the operating mode of the control plane.
type Mode string

const (
	ModeCentralized Mode = "centralized" // centralized control plane
	ModeDistributed Mode = "distributed" // distributed control plane
)

// Config is the control plane configuration.
type Config struct {
	Enabled            bool   `json:"enabled"`
	Mode               Mode   `json:"mode"`               // centralized or distributed
	ListenAddr         string `json:"listen_addr"`        // e.g. "0.0.0.0:8443"
	CertFile           string `json:"cert_file"`          // server certificate path
	KeyFile            string `json:"key_file"`           // server private key path
	CAFile             string `json:"ca_file"`            // CA certificate path for client auth
	HeartbeatInterval  int    `json:"heartbeat_interval"` // seconds (default 10)
	HeartbeatTimeout   int    `json:"heartbeat_timeout"`  // seconds (default 30)
	ZeroTouchProvision bool   `json:"zero_touch_provision"` // auto-register enforcement points on first boot
}

// EnforcementPoint represents an enforcement point registered with the control plane.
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

// Heartbeat is the heartbeat message received from an enforcement point.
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

// ConfigResponse is the configuration response sent to enforcement points.
type ConfigResponse struct {
	Version      string            `json:"version"`
	Policies     []byte            `json:"policies"`     // encrypted firewall policies
	Rules        []byte            `json:"rules"`        // firewall rules
	NAT          []byte            `json:"nat"`          // NAT configuration
	VPN          []byte            `json:"vpn"`          // VPN configuration
	Certificates []byte            `json:"certificates"` // SSL/TLS certificates
	Metadata     map[string]string `json:"metadata"`     // additional metadata
}

// FirmwareUpdate is a firmware update sent to enforcement points.
type FirmwareUpdate struct {
	Version   string `json:"version"`
	URL       string `json:"url"`         // download URL
	Checksum  string `json:"checksum"`    // SHA256 checksum
	Size      int64  `json:"size"`        // file size in bytes
	Critical  bool   `json:"critical"`    // critical security update
	Rollback  bool   `json:"rollback"`    // allow rollback on failure
}

// ControlPlane is the central Zero Trust control plane.
type ControlPlane struct {
	mu        sync.RWMutex
	config    Config
	points    map[string]*EnforcementPoint
	tlsConfig *tls.Config
	server    *http.Server
	running   bool
}

// NewControlPlane creates a control plane.
func NewControlPlane(config Config) *ControlPlane {
	return &ControlPlane{
		config:   config,
		points:   make(map[string]*EnforcementPoint),
	}
}

// Config returns the current config.
func (cp *ControlPlane) Config() Config {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	return cp.config
}

// UpdateConfig replaces the control plane configuration.
func (cp *ControlPlane) UpdateConfig(config Config) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.config = config
}

// Start starts the control plane - begins listening for enforcement point connections.
// Blocks until stopCh is closed.
func (cp *ControlPlane) Start(stopCh <-chan struct{}) error {
	cp.mu.Lock()
	cp.running = true
	cp.mu.Unlock()

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if cp.config.CertFile != "" && cp.config.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cp.config.CertFile, cp.config.KeyFile)
		if err != nil {
			return fmt.Errorf("load server cert: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	if cp.config.CAFile != "" {
		caCert, err := os.ReadFile(cp.config.CAFile)
		if err == nil {
			caPool := x509.NewCertPool()
			caPool.AppendCertsFromPEM(caCert)
			tlsConfig.ClientCAs = caPool
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/enforcement/", cp.handleEnforcement)

	cp.server = &http.Server{
		Addr:      cp.config.ListenAddr,
		TLSConfig: tlsConfig,
		Handler:   mux,
	}

	go func() {
		if err := cp.server.ListenAndServeTLS(cp.config.CertFile, cp.config.KeyFile); err != nil && err != http.ErrServerClosed {
			// Log error
		}
	}()

	<-stopCh

	cp.mu.Lock()
	cp.running = false
	cp.mu.Unlock()

	return cp.server.Close()
}

// handleEnforcement handles enforcement point requests.
func (cp *ControlPlane) handleEnforcement(w http.ResponseWriter, r *http.Request) {
	// Extract device ID from URL path
	deviceID := extractDeviceID(r.URL.Path)
	if deviceID == "" {
		http.Error(w, "invalid device ID", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodPost:
		if r.URL.Path == "/api/v1/enforcement/"+deviceID+"/heartbeat" {
			cp.handleHeartbeat(w, r, deviceID)
		} else {
			http.Error(w, "not found", http.StatusNotFound)
		}
	case http.MethodGet:
		if r.URL.Path == "/api/v1/enforcement/"+deviceID+"/config" {
			cp.handleConfig(w, r, deviceID)
		} else if r.URL.Path == "/api/v1/enforcement/"+deviceID+"/firmware" {
			cp.handleFirmware(w, r, deviceID)
		} else {
			http.Error(w, "not found", http.StatusNotFound)
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleHeartbeat processes a heartbeat from an enforcement point.
func (cp *ControlPlane) handleHeartbeat(w http.ResponseWriter, r *http.Request, deviceID string) {
	var hb Heartbeat
	if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	cp.mu.Lock()
	ep, ok := cp.points[deviceID]
	if !ok {
		ep = &EnforcementPoint{
			ID:       deviceID,
			Status:   hb.Status,
			Version:  hb.Version,
		}
		cp.points[deviceID] = ep
	}
	ep.Status = hb.Status
	ep.LastHeartbeat = hb.Timestamp
	ep.CPUUsage = hb.CPUUsage
	ep.MemoryUsage = hb.MemoryUsage
	ep.DiskUsage = hb.DiskUsage
	cp.mu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}

// handleConfig serves configuration to an enforcement point.
func (cp *ControlPlane) handleConfig(w http.ResponseWriter, r *http.Request, deviceID string) {
	cp.mu.RLock()
	_, ok := cp.points[deviceID]
	cp.mu.RUnlock()

	if !ok {
		http.Error(w, "enforcement point not found", http.StatusNotFound)
		return
	}

	resp := ConfigResponse{
		Version:   "1.0.0",
		Policies:  nil,
		Rules:     nil,
		NAT:       nil,
		VPN:       nil,
		Certificates: nil,
		Metadata:  map[string]string{},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// handleFirmware serves firmware update info to an enforcement point.
func (cp *ControlPlane) handleFirmware(w http.ResponseWriter, r *http.Request, deviceID string) {
	cp.mu.RLock()
	_, ok := cp.points[deviceID]
	cp.mu.RUnlock()

	if !ok {
		http.Error(w, "enforcement point not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotModified) // no update available by default
}

// extractDeviceID extracts the device ID from a URL path like /api/v1/enforcement/{deviceID}/...
func extractDeviceID(path string) string {
	prefix := "/api/v1/enforcement/"
	if len(path) <= len(prefix) {
		return ""
	}
	rest := path[len(prefix):]
	if rest == "" {
		return ""
	}
	// Extract the first segment after the prefix
	for i, c := range rest {
		if c == '/' {
			return rest[:i]
		}
	}
	return rest
}

// EnforcementPoints returns all registered enforcement points.
func (cp *ControlPlane) EnforcementPoints() []*EnforcementPoint {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	out := make([]*EnforcementPoint, 0, len(cp.points))
	for _, ep := range cp.points {
		out = append(out, ep)
	}
	return out
}

// IsRunning returns whether the control plane is running.
func (cp *ControlPlane) IsRunning() bool {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	return cp.running
}
