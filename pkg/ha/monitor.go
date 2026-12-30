package ha

import (
	"fmt"
	"net/http"
	"time"

	"cfw/pkg/policy"
)

// Monitor performs health checks on an HA peer.
type Monitor struct {
	httpClient *http.Client
	apiKey     string
	interval   time.Duration
	threshold  time.Duration
}

// NewMonitor creates a Monitor that checks a peer every interval, marking it
// faulty after threshold of silence.
func NewMonitor(apiKey string, interval, threshold time.Duration) *Monitor {
	return &Monitor{
		httpClient: &http.Client{Timeout: 2 * time.Second},
		apiKey:     apiKey,
		interval:   interval,
		threshold:  threshold,
	}
}

// Check performs a single health check against the peer's /healthz endpoint.
// It returns true if the peer responded 200 OK.
func (m *Monitor) Check(peer *Peer) bool {
	if peer == nil || peer.Address == "" {
		return false
	}
	port := peer.HealthPort
	if port == 0 {
		port = 8443
	}
	url := fmt.Sprintf("http://%s:%d/healthz", peer.Address, port)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return false
	}
	if m.apiKey != "" {
		req.Header.Set("X-API-Key", m.apiKey)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// Interval returns the check interval.
func (m *Monitor) Interval() time.Duration { return m.interval }

// Threshold returns the unhealthy threshold.
func (m *Monitor) Threshold() time.Duration { return m.threshold }

// HAManager coordinates VRRP state, config sync, and health monitoring for an HA pair.
type HAManager struct {
	Pair     *Pair
	Syncer   *Syncer
	Monitor  *Monitor
	VRRP ifaceVRRP
}

// ifaceVRRP abstracts VRRP/keepalived control so the manager can be tested.
type ifaceVRRP interface {
	SetState(state State) error
	State() State
}

// NewHAManager creates an HA manager for the given pair.
func NewHAManager(pair *Pair, apiKey string) *HAManager {
	return &HAManager{
		Pair:    pair,
		Syncer:  NewSyncer(apiKey),
		Monitor: NewMonitor(apiKey, 2*time.Second, 10*time.Second),
		VRRP:    nil,
	}
}

// SetVRRP binds a VRRP implementation to the manager.
func (m *HAManager) SetVRRP(v ifaceVRRP) {
	m.VRRP = v
}

// Tick performs one monitoring cycle: health-check the remote peer, update VRRP
// state accordingly, and sync config if we are master.
func (m *HAManager) Tick(localPolicies policy.PolicyList) error {
	if m.Pair == nil || m.Pair.Remote == nil {
		return nil
	}

	healthy := m.Monitor.Check(m.Pair.Remote)
	if healthy {
		m.Pair.Remote.LastSeen = time.Now()
		m.Pair.Remote.State = StateBackup
		m.Pair.Local.State = StateMaster
	} else {
		m.Pair.Remote.State = StateFault
		// If we're active and remote is faulty, stay master (failover already happened or we are master).
		if m.Pair.Local.Role == RoleActive {
			m.Pair.Local.State = StateMaster
		}
	}

	// Sync config from master to backup. If we are master, push to remote.
	if m.VRRP != nil && m.VRRP.State() == StateMaster {
		if err := m.Syncer.SyncToPeer(m.Pair.Remote, localPolicies); err != nil {
			return err
		}
		// Sync conntrack session table for transparent failover (ADR 0006).
		ct, err := DumpConntrack()
		if err != nil {
			return fmt.Errorf("dump conntrack: %w", err)
		}
		if err := m.Syncer.SyncConntrackToPeer(m.Pair.Remote, ct); err != nil {
			return fmt.Errorf("sync conntrack: %w", err)
		}
	}
	return nil
}
