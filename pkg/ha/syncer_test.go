package ha

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"cfw/pkg/policy"
)

func TestSyncDiff(t *testing.T) {
	local := policy.PolicyList{
		{ID: "1", Name: "a", Action: policy.ActionAccept, Enabled: true},
		{ID: "2", Name: "b", Action: policy.ActionDeny, Enabled: true},
	}
	remote := policy.PolicyList{
		{ID: "1", Name: "a", Action: policy.ActionAccept, Enabled: true},
		{ID: "3", Name: "c", Action: policy.ActionAccept, Enabled: true},
	}

	d := Diff(local, remote)
	if len(d.Added) != 1 || d.Added[0].ID != "2" {
		t.Fatalf("expected added [2], got %v", d.Added)
	}
	if len(d.Removed) != 1 || d.Removed[0].ID != "3" {
		t.Fatalf("expected removed [3], got %v", d.Removed)
	}
	if len(d.Unchanged) != 1 || d.Unchanged[0].ID != "1" {
		t.Fatalf("expected unchanged [1], got %v", d.Unchanged)
	}
	if len(d.Changed) != 0 {
		t.Fatalf("expected no changes, got %v", d.Changed)
	}
}

func TestSyncDiffChanged(t *testing.T) {
	local := policy.PolicyList{
		{ID: "1", Name: "a", Action: policy.ActionAccept, Enabled: true},
	}
	remote := policy.PolicyList{
		{ID: "1", Name: "a-changed", Action: policy.ActionDeny, Enabled: true},
	}

	d := Diff(local, remote)
	if len(d.Changed) != 1 || d.Changed[0].ID != "1" {
		t.Fatalf("expected changed [1], got %v", d.Changed)
	}
}

func TestSyncerSyncToPeer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "testkey" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	peer := &Peer{ID: "fw2", Address: "10.0.0.2", SyncURL: srv.URL}
	syncer := NewSyncer("testkey")

	pl := policy.PolicyList{{ID: "1", Name: "a", Action: policy.ActionAccept, Enabled: true}}
	if err := syncer.SyncToPeer(peer, pl); err != nil {
		t.Fatalf("sync: %v", err)
	}
}

func TestSyncerSyncFromPeer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "testkey" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := syncResponse{
			Policies: policy.PolicyList{{ID: "1", Name: "synced", Action: policy.ActionAccept, Enabled: true}},
			Count:    1,
		}
		b, err := json.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	peer := &Peer{ID: "fw2", Address: "10.0.0.2", SyncURL: srv.URL}
	syncer := NewSyncer("testkey")

	pl, err := syncer.SyncFromPeer(peer)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(pl) != 1 || pl[0].Name != "synced" {
		t.Fatalf("expected synced policy, got %v", pl)
	}
}

func TestSyncerSyncConntrackToPeer(t *testing.T) {
	var received *ConntrackTable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "testkey" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req syncRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		received = req.Conntrack
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	peer := &Peer{ID: "fw2", Address: "10.0.0.2", SyncURL: srv.URL}
	syncer := NewSyncer("testkey")

	ct := &ConntrackTable{
		Entries: []*ConntrackEntry{
			{
				Tuple: ConntrackTuple{
					SrcIP:   "10.0.0.5",
					DstIP:   "192.168.0.50",
					SrcPort: 12345,
					DstPort: 80,
					Proto:   6,
				},
				Status:  1,
				Timeout: 43200,
			},
		},
	}
	if err := syncer.SyncConntrackToPeer(peer, ct); err != nil {
		t.Fatalf("sync conntrack: %v", err)
	}
	if received == nil {
		t.Fatal("expected conntrack to be received")
	}
	if len(received.Entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(received.Entries))
	}
	if received.Entries[0].Tuple.DstPort != 80 {
		t.Fatalf("expected dst port 80, got %d", received.Entries[0].Tuple.DstPort)
	}
	if received.Entries[0].Tuple.SrcIP != "10.0.0.5" {
		t.Fatalf("expected src IP 10.0.0.5, got %s", received.Entries[0].Tuple.SrcIP)
	}
}

func TestSyncerSyncConntrackFromPeer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "testkey" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := syncResponse{
			Conntrack: &ConntrackTable{
				Entries: []*ConntrackEntry{
					{
						Tuple: ConntrackTuple{
							SrcIP:   "10.0.0.5",
							DstIP:   "192.168.0.50",
							SrcPort: 12345,
							DstPort: 80,
							Proto:   6,
						},
						Status:  1,
						Timeout: 43200,
					},
				},
			},
		}
		b, err := json.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	peer := &Peer{ID: "fw2", Address: "10.0.0.2", SyncURL: srv.URL}
	syncer := NewSyncer("testkey")

	ct, err := syncer.SyncConntrackFromPeer(peer)
	if err != nil {
		t.Fatalf("pull conntrack: %v", err)
	}
	if ct == nil || len(ct.Entries) != 1 {
		t.Fatalf("expected 1 conntrack entry, got %v", ct)
	}
	if ct.Entries[0].Tuple.DstPort != 80 {
		t.Fatalf("expected dst port 80, got %d", ct.Entries[0].Tuple.DstPort)
	}
}

func TestSyncerSyncConntrackEmpty(t *testing.T) {
	syncer := NewSyncer("testkey")
	peer := &Peer{ID: "fw2", Address: "10.0.0.2", SyncURL: "http://localhost:1"}
	// Empty conntrack should not error (nothing to sync)
	if err := syncer.SyncConntrackToPeer(peer, &ConntrackTable{}); err != nil {
		t.Fatalf("expected no error for empty conntrack, got: %v", err)
	}
}
