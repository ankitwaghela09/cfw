package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cfw/pkg/ha"
	"cfw/pkg/policy"
	"cfw/pkg/upgrade"
)

func newTestServer(t *testing.T, apply bool) *Server {
	t.Helper()
	s, err := NewServer("127.0.0.1:0", "", map[string][]string{"LAN": {"eth0"}, "WAN": {"eth1"}}, apply)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s
}

func TestHealthz(t *testing.T) {
	s := newTestServer(t, false)
	req := httptest.NewRequest("GET", "/healthz", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "ok") {
		t.Fatalf("expected 'ok' in body, got %s", w.Body.String())
	}
}

func TestAPIKeyRequired(t *testing.T) {
	s := newTestServer(t, false)
	req := httptest.NewRequest("GET", "/api/v1/policies", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", w.Code)
	}
}

func TestInvalidAPIKey(t *testing.T) {
	s := newTestServer(t, false)
	req := httptest.NewRequest("GET", "/api/v1/policies", nil)
	req.Header.Set("X-API-Key", "wrong")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with invalid key, got %d", w.Code)
	}
}

func TestCRUDViaHTTP(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// create
	reqBody := `{"id":"p1","name":"allow-http","src_zone":"LAN","dst_zone":"WAN","src_addr":["10.0.0.0/24"],"dst_addr":["192.168.0.0/24"],"service":["tcp/80"],"action":"accept","log":true,"enabled":true}`
	req := httptest.NewRequest("POST", "/api/v1/policies", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d: %s", w.Code, w.Body.String())
	}

	// get
	req = httptest.NewRequest("GET", "/api/v1/policies/p1", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 get, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "allow-http") {
		t.Fatalf("expected policy name in body, got %s", w.Body.String())
	}

	// list
	req = httptest.NewRequest("GET", "/api/v1/policies", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "p1") {
		t.Fatalf("expected policy id in list, got %s", w.Body.String())
	}

	// update
	reqBody = `{"id":"p1","name":"allow-http-updated","src_zone":"LAN","dst_zone":"WAN","src_addr":["10.0.0.0/24"],"dst_addr":["192.168.0.0/24"],"service":["tcp/80"],"action":"deny","log":true,"enabled":true}`
	req = httptest.NewRequest("PUT", "/api/v1/policies/p1", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 update, got %d", w.Code)
	}

	// get after update
	req = httptest.NewRequest("GET", "/api/v1/policies/p1", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "allow-http-updated") {
		t.Fatalf("expected updated name, got %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "deny") {
		t.Fatalf("expected updated action deny, got %s", w.Body.String())
	}

	// delete
	req = httptest.NewRequest("DELETE", "/api/v1/policies/p1", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 delete, got %d", w.Code)
	}

	// get after delete -> 404
	req = httptest.NewRequest("GET", "/api/v1/policies/p1", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", w.Code)
	}
}

func TestApplyDryRun(t *testing.T) {
	s := newTestServer(t, false) // apply=false -> dry run
	key := "admin"

	// create a policy so there's something to render
	reqBody := `{"id":"p1","name":"allow-http","src_zone":"LAN","dst_zone":"WAN","src_addr":["10.0.0.0/24"],"dst_addr":["192.168.0.0/24"],"service":["tcp/80"],"action":"accept","log":true,"enabled":true}`
	req := httptest.NewRequest("POST", "/api/v1/policies", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	// apply endpoint
	req = httptest.NewRequest("POST", "/api/v1/apply", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 apply, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "add table inet cfw") {
		t.Fatalf("expected nftables commands in apply response, got %s", w.Body.String())
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["applied"] != false {
		t.Fatalf("expected applied=false in dry run, got %v", out["applied"])
	}
}

func TestCreateDuplicateID(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"
	reqBody := `{"id":"dup","name":"x","action":"accept","enabled":true}`
	req := httptest.NewRequest("POST", "/api/v1/policies", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("first create: expected 201, got %d", w.Code)
	}

	// Recreate the request because the body reader was consumed on the first call.
	req2 := httptest.NewRequest("POST", "/api/v1/policies", strings.NewReader(reqBody))
	req2.Header.Set("X-API-Key", key)
	req2.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req2)
	if w.Code != http.StatusConflict {
		t.Fatalf("second create: expected 409, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateMissing(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"
	reqBody := `{"id":"nope","name":"x","action":"accept","enabled":true}`
	req := httptest.NewRequest("PUT", "/api/v1/policies/nope", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 update missing, got %d", w.Code)
	}
}

func TestDeleteMissing(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"
	req := httptest.NewRequest("DELETE", "/api/v1/policies/nope", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 delete missing, got %d", w.Code)
	}
}

func TestApplyCallsNft(t *testing.T) {
	// Override nftApply to capture calls instead of running nft.
	var captured []string
	orig := nftApply
	nftApply = func(cmds []string) error {
		captured = append(captured, cmds...)
		return nil
	}
	defer func() { nftApply = orig }()

	s := newTestServer(t, true) // apply=true
	key := "admin"
	reqBody := `{"id":"p1","name":"allow-http","src_zone":"LAN","dst_zone":"WAN","src_addr":["10.0.0.0/24"],"dst_addr":["192.168.0.0/24"],"service":["tcp/80"],"action":"accept","log":true,"enabled":true}`
	req := httptest.NewRequest("POST", "/api/v1/policies", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	req = httptest.NewRequest("POST", "/api/v1/apply", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("apply: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(captured) == 0 {
		t.Fatalf("expected nftApply to be called with commands")
	}
	foundTable := false
	for _, c := range captured {
		if c == "add table inet cfw" {
			foundTable = true
		}
	}
	if !foundTable {
		t.Fatalf("expected 'add table inet cfw' in captured commands, got %v", captured)
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["applied"] != true {
		t.Fatalf("expected applied=true, got %v", out["applied"])
	}
}

func TestPolicyModelRoundTrip(t *testing.T) {
	// Ensure fromAPI/toAPI round-trips correctly.
	orig := &policy.Policy{
		ID:       "rt",
		Name:     "round-trip",
		SrcZone:  "LAN",
		DstZone:  "WAN",
		SrcAddr:  []*policy.Address{policy.InlineCIDR("10.0.0.0/24")},
		DstAddr:  []*policy.Address{policy.InlineCIDR("192.168.0.0/24")},
		Service:  []*policy.Service{policy.InlineTCP(80, 443)},
		Action:   policy.ActionAccept,
		Log:      true,
		Enabled:  true,
		Schedule: "always",
		NATMode:  policy.NATSNAT,
	}
	api := toAPI(orig)
	back, err := fromAPI(api)
	if err != nil {
		t.Fatalf("fromAPI: %v", err)
	}
	if back.ID != orig.ID || back.Name != orig.Name {
		t.Fatalf("ID/name mismatch: %+v", back)
	}
	if back.Action != orig.Action || back.NATMode != orig.NATMode {
		t.Fatalf("action/nat mismatch: %+v", back)
	}
	if len(back.SrcAddr) != 1 || back.SrcAddr[0].String() != "10.0.0.0/24" {
		t.Fatalf("src addr mismatch: %+v", back.SrcAddr)
	}
	if len(back.Service) != 1 {
		t.Fatalf("expected 1 service, got %d", len(back.Service))
	}
	if len(back.Service[0].PortRanges) != 2 {
		t.Fatalf("expected 2 port ranges, got %d", len(back.Service[0].PortRanges))
	}
}

func TestSyncConntrackInbound(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// Override restore seam — nft binary not available on Windows test host
	origRestore := ha.RestoreConntrackFunc
	ha.RestoreConntrackFunc = func(ct *ha.ConntrackTable) error {
		if len(ct.Entries) != 1 || ct.Entries[0].Tuple.DstPort != 80 {
			t.Fatalf("unexpected conntrack payload: %+v", ct)
		}
		return nil
	}
	defer func() { ha.RestoreConntrackFunc = origRestore }()

	ct := &ha.ConntrackTable{
		Entries: []*ha.ConntrackEntry{
			{
				Tuple: ha.ConntrackTuple{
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
	body, _ := json.Marshal(map[string]any{"conntrack": ct})
	req := httptest.NewRequest("POST", "/api/v1/sync/conntrack", strings.NewReader(string(body)))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", w.Code, w.Body.String())
	}
}

func TestSyncConntrackInboundMissingKey(t *testing.T) {
	s := newTestServer(t, false)
	req := httptest.NewRequest("POST", "/api/v1/sync/conntrack", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", w.Code)
	}
}

func TestSyncConntrackOutbound(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// Override dump seam — nft binary not available on Windows test host
	origDump := ha.DumpConntrackFunc
	ha.DumpConntrackFunc = func() (*ha.ConntrackTable, error) {
		return &ha.ConntrackTable{
			Entries: []*ha.ConntrackEntry{
				{
					Tuple: ha.ConntrackTuple{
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
		}, nil
	}
	defer func() { ha.DumpConntrackFunc = origDump }()

	req := httptest.NewRequest("GET", "/api/v1/sync/conntrack", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	ct, ok := out["conntrack"].(map[string]any)
	if !ok {
		t.Fatalf("expected 'conntrack' object in response, got %v", out)
	}
	entries, ok := ct["entries"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("expected 1 conntrack entry, got %v", entries)
	}
}

func TestSyncConntrackOutboundMissingKey(t *testing.T) {
	s := newTestServer(t, false)
	req := httptest.NewRequest("GET", "/api/v1/sync/conntrack", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", w.Code)
	}
}

func TestUpgradeStatus(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// Override write and boot seams — block devices not available in tests
	s.upgrade.SetWriteImage(func(p upgrade.Partition, image string) error { return nil })
	s.upgrade.SetSetBootPartition(func(p upgrade.Partition) error { return nil })

	req := httptest.NewRequest("GET", "/api/v1/upgrade/status", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["active"] != "A" {
		t.Fatalf("expected active A, got %v", out["active"])
	}
	if out["passive"] != "B" {
		t.Fatalf("expected passive B, got %v", out["passive"])
	}
	if out["state"] != "idle" {
		t.Fatalf("expected idle state, got %v", out["state"])
	}
}

func TestUpgradeFirmware(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// Override write and boot seams — block devices not available in tests
	s.upgrade.SetWriteImage(func(p upgrade.Partition, image string) error { return nil })
	s.upgrade.SetSetBootPartition(func(p upgrade.Partition) error { return nil })

	body := `{"image": "/firmware/v2.0.img"}`
	req := httptest.NewRequest("POST", "/api/v1/upgrade", strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["state"] != "pending" {
		t.Fatalf("expected pending state after upgrade, got %v", out["state"])
	}
	if out["target"] != "B" {
		t.Fatalf("expected target B, got %v", out["target"])
	}
}

func TestUpgradeFirmwareMissingImage(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	body := `{}`
	req := httptest.NewRequest("POST", "/api/v1/upgrade", strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without image, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpgradeFirmwareMissingKey(t *testing.T) {
	s := newTestServer(t, false)
	body := `{"image": "/firmware/v2.0.img"}`
	req := httptest.NewRequest("POST", "/api/v1/upgrade", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", w.Code)
	}
}

func TestRollbackFirmware(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// Override write and boot seams — block devices not available in tests
	s.upgrade.SetWriteImage(func(p upgrade.Partition, image string) error { return nil })
	s.upgrade.SetSetBootPartition(func(p upgrade.Partition) error { return nil })

	// First upgrade
	body := `{"image": "/firmware/v2.0.img"}`
	req := httptest.NewRequest("POST", "/api/v1/upgrade", strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("upgrade: expected 200, got %d", w.Code)
	}

	// Then rollback
	req = httptest.NewRequest("POST", "/api/v1/rollback", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["state"] != "idle" {
		t.Fatalf("expected idle after rollback, got %v", out["state"])
	}
	if out["active"] != "A" {
		t.Fatalf("expected active A after rollback, got %v", out["active"])
	}
}

func TestRollbackFirmwareMissingKey(t *testing.T) {
	s := newTestServer(t, false)
	req := httptest.NewRequest("POST", "/api/v1/rollback", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", w.Code)
	}
}

func TestRollbackFirmwareWhenIdle(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	req := httptest.NewRequest("POST", "/api/v1/rollback", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 rolling back when idle, got %d: %s", w.Code, w.Body.String())
	}
}

func TestSDWANStatus(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	req := httptest.NewRequest("GET", "/api/v1/sdwan/status", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["running"] != false {
		t.Fatalf("expected running=false, got %v", out["running"])
	}
	if _, ok := out["links"]; !ok {
		t.Fatal("expected links in status")
	}
}

func TestSDWANLinksCRUD(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// Create a link
	body := `{"id":"wan1","name":"Primary WAN","type":"ethernet","interface":"eth1","gateway":"10.0.0.1","weight":100,"enabled":true}`
	req := httptest.NewRequest("POST", "/api/v1/sdwan/links", strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	// List links
	req = httptest.NewRequest("GET", "/api/v1/sdwan/links", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	links, ok := out["links"].([]any)
	if !ok || len(links) != 1 {
		t.Fatalf("expected 1 link, got %v", links)
	}

	// Get single link
	req = httptest.NewRequest("GET", "/api/v1/sdwan/links/wan1", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var linkOut map[string]any
	json.Unmarshal(w.Body.Bytes(), &linkOut)
	if linkOut["id"] != "wan1" {
		t.Fatalf("expected id wan1, got %v", linkOut["id"])
	}

	// Update link
	body = `{"id":"wan1","name":"Updated WAN","type":"ethernet","interface":"eth1","gateway":"10.0.0.1","weight":50,"enabled":true}`
	req = httptest.NewRequest("PUT", "/api/v1/sdwan/links/wan1", strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	json.Unmarshal(w.Body.Bytes(), &linkOut)
	if linkOut["name"] != "Updated WAN" {
		t.Fatalf("expected updated name, got %v", linkOut["name"])
	}

	// Delete link
	req = httptest.NewRequest("DELETE", "/api/v1/sdwan/links/wan1", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", w.Code)
	}

	// Verify deleted
	req = httptest.NewRequest("GET", "/api/v1/sdwan/links/wan1", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", w.Code)
	}
}

func TestSDWANLinkMissingKey(t *testing.T) {
	s := newTestServer(t, false)
	req := httptest.NewRequest("GET", "/api/v1/sdwan/links", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", w.Code)
	}
}

func TestSDWANRoute(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	body := `{"id":"r1","name":"LAN to WAN","src_zone":"LAN","dst_zone":"WAN","strategy":"primary_backup","action":"failover","enabled":true}`
	req := httptest.NewRequest("POST", "/api/v1/sdwan/routes", strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	// List routes
	req = httptest.NewRequest("GET", "/api/v1/sdwan/routes", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	routes, ok := out["routes"].([]any)
	if !ok || len(routes) != 1 {
		t.Fatalf("expected 1 route, got %v", routes)
	}
}

func TestSDWANStartStop(t *testing.T) {
	s := newTestServer(t, false)
	key := "admin"

	// Start
	req := httptest.NewRequest("POST", "/api/v1/sdwan/start", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Stop
	req = httptest.NewRequest("POST", "/api/v1/sdwan/stop", nil)
	req.Header.Set("X-API-Key", key)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

