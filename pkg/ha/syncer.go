package ha

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"cfw/pkg/policy"
)

// Syncer pushes/pulls firewall config between HA peers via the REST API.
type Syncer struct {
	httpClient *http.Client
	apiKey     string
}

// NewSyncer creates a Syncer with the given API key for authenticating to peers.
func NewSyncer(apiKey string) *Syncer {
	return &Syncer{
		httpClient: &http.Client{Timeout: 5 * time.Second},
		apiKey:     apiKey,
	}
}

// SyncToPeer pushes the local policy list to a remote peer's REST API.
func (s *Syncer) SyncToPeer(peer *Peer, pl policy.PolicyList) error {
	if peer == nil {
		return fmt.Errorf("peer is nil")
	}
	if peer.SyncURL == "" {
		return fmt.Errorf("peer %s has no sync URL", peer.ID)
	}

	payload := syncRequest{
		Policies: pl,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal sync payload: %w", err)
	}

	url := peer.SyncURL + "/api/v1/sync"
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create sync request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.apiKey)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sync request to %s failed: %w", peer.Address, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("sync to %s returned %d: %s", peer.Address, resp.StatusCode, string(respBody))
	}
	return nil
}

// SyncFromPeer pulls the policy list from a remote peer's REST API.
func (s *Syncer) SyncFromPeer(peer *Peer) (policy.PolicyList, error) {
	if peer == nil {
		return nil, fmt.Errorf("peer is nil")
	}
	if peer.SyncURL == "" {
		return nil, fmt.Errorf("peer %s has no sync URL", peer.ID)
	}

	url := peer.SyncURL + "/api/v1/policies"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("create pull request: %w", err)
	}
	req.Header.Set("X-API-Key", s.apiKey)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pull request to %s failed: %w", peer.Address, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("pull from %s returned %d: %s", peer.Address, resp.StatusCode, string(respBody))
	}

	var envelope syncResponse
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("decode sync response: %w", err)
	}
	return envelope.Policies, nil
}

// SyncConntrackToPeer pushes the local conntrack table to a remote peer.
func (s *Syncer) SyncConntrackToPeer(peer *Peer, ct *ConntrackTable) error {
	if peer == nil {
		return fmt.Errorf("peer is nil")
	}
	if peer.SyncURL == "" {
		return fmt.Errorf("peer %s has no sync URL", peer.ID)
	}
	if ct == nil || len(ct.Entries) == 0 {
		return nil // nothing to sync
	}

	payload := syncRequest{
		Conntrack: ct,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal conntrack sync payload: %w", err)
	}

	url := peer.SyncURL + "/api/v1/sync/conntrack"
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create conntrack sync request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.apiKey)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("conntrack sync request to %s failed: %w", peer.Address, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("conntrack sync to %s returned %d: %s", peer.Address, resp.StatusCode, string(respBody))
	}
	return nil
}

// SyncConntrackFromPeer pulls the conntrack table from a remote peer.
func (s *Syncer) SyncConntrackFromPeer(peer *Peer) (*ConntrackTable, error) {
	if peer == nil {
		return nil, fmt.Errorf("peer is nil")
	}
	if peer.SyncURL == "" {
		return nil, fmt.Errorf("peer %s has no sync URL", peer.ID)
	}

	url := peer.SyncURL + "/api/v1/sync/conntrack"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("create conntrack pull request: %w", err)
	}
	req.Header.Set("X-API-Key", s.apiKey)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("conntrack pull request to %s failed: %w", peer.Address, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("conntrack pull from %s returned %d: %s", peer.Address, resp.StatusCode, string(respBody))
	}

	var envelope syncResponse
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("decode conntrack sync response: %w", err)
	}
	return envelope.Conntrack, nil
}

// syncRequest is the POST /api/v1/sync body.
type syncRequest struct {
	Policies   policy.PolicyList   `json:"policies"`
	Conntrack  *ConntrackTable     `json:"conntrack,omitempty"`
}

// syncResponse is the GET /api/v1/policies envelope.
type syncResponse struct {
	Policies  policy.PolicyList `json:"policies"`
	Count     int               `json:"count"`
	Conntrack *ConntrackTable   `json:"conntrack,omitempty"`
}

// ConfigDiff describes differences between two policy lists.
type ConfigDiff struct {
	Added    []*policy.Policy
	Removed  []*policy.Policy
	Changed  []*policy.Policy
	Unchanged []*policy.Policy
}

// Diff compares local and remote policy lists by ID.
func Diff(local, remote policy.PolicyList) ConfigDiff {
	remoteByID := make(map[string]*policy.Policy)
	for _, p := range remote {
		remoteByID[p.ID] = p
	}
	localByID := make(map[string]*policy.Policy)
	for _, p := range local {
		localByID[p.ID] = p
	}

	d := ConfigDiff{}
	seen := make(map[string]bool)
	for _, p := range local {
		rp, exists := remoteByID[p.ID]
		seen[p.ID] = true
		if !exists {
			d.Added = append(d.Added, p)
		} else if !policyEqual(p, rp) {
			d.Changed = append(d.Changed, p)
		} else {
			d.Unchanged = append(d.Unchanged, p)
		}
	}
	for _, p := range remote {
		if !seen[p.ID] {
			d.Removed = append(d.Removed, p)
		}
	}
	return d
}

// policyEqual reports whether two policies are semantically equal.
func policyEqual(a, b *policy.Policy) bool {
	if a.ID != b.ID || a.Name != b.Name || a.SrcZone != b.SrcZone || a.DstZone != b.DstZone {
		return false
	}
	if a.Action != b.Action || a.Log != b.Log || a.Enabled != b.Enabled {
		return false
	}
	if a.Schedule != b.Schedule || a.NATMode != b.NATMode {
		return false
	}
	if len(a.SrcAddr) != len(b.SrcAddr) || len(a.DstAddr) != len(b.DstAddr) || len(a.Service) != len(b.Service) {
		return false
	}
	for i := range a.SrcAddr {
		if a.SrcAddr[i].String() != b.SrcAddr[i].String() {
			return false
		}
	}
	for i := range a.DstAddr {
		if a.DstAddr[i].String() != b.DstAddr[i].String() {
			return false
		}
	}
	for i := range a.Service {
		if a.Service[i].String() != b.Service[i].String() {
			return false
		}
	}
	return true
}
