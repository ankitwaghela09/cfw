package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strings"

	"cfw/pkg/ha"
	"cfw/pkg/nftables"
	"cfw/pkg/policy"
	"cfw/pkg/sdwan"
	"cfw/pkg/upgrade"
)

// Server is the cfwd HTTP server.
type Server struct {
	listen   string
	zoneIF   map[string][]string
	apply    bool
	store    ConfigStore
	renderer *nftables.Renderer
	upgrade  *upgrade.Manager
	sdwan    *sdwan.Manager
	mux      *http.ServeMux
}

// policyAPI is the JSON wire format for a firewall policy.
type policyAPI struct {
	ID       string   `json:"id"`
	Name     string   `json:"name,omitempty"`
	SrcZone  string   `json:"src_zone,omitempty"`
	DstZone  string   `json:"dst_zone,omitempty"`
	SrcAddr  []string `json:"src_addr,omitempty"`
	DstAddr  []string `json:"dst_addr,omitempty"`
	Service  []string `json:"service,omitempty"`
	Action   string   `json:"action"`
	Log      bool     `json:"log"`
	Enabled  bool     `json:"enabled"`
	Schedule string   `json:"schedule,omitempty"`
	NATMode  string   `json:"nat_mode,omitempty"`
}

// NewServer creates a Server bound to listen, using zoneIF for zone-to-interface
// mapping. apply controls whether rendered nftables commands are executed.
func NewServer(listen string, configPath string, zoneIF map[string][]string, apply bool) (*Server, error) {
	var store ConfigStore
	store = NewMemoryStore()
	if configPath != "" {
		fs, err := NewFileStore(configPath)
		if err != nil {
			return nil, err
		}
		store = fs
	}
	s := &Server{
		listen:   listen,
		zoneIF:   zoneIF,
		apply:    apply,
		store:    store,
		renderer: nftables.NewRenderer(zoneIF),
		upgrade:  upgrade.NewManager("/var/lib/cfw/upgrade"),
		sdwan:    sdwan.NewManager(sdwan.NewInMemoryStore()),
		mux:      http.NewServeMux(),
	}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/policies", s.requireAPIKey(s.listPolicies))
	m.HandleFunc("POST /api/v1/policies", s.requireAPIKey(s.createPolicy))
	m.HandleFunc("GET /api/v1/policies/", s.requireAPIKey(s.getPolicy))
	m.HandleFunc("PUT /api/v1/policies/", s.requireAPIKey(s.updatePolicy))
	m.HandleFunc("DELETE /api/v1/policies/", s.requireAPIKey(s.deletePolicy))
	m.HandleFunc("POST /api/v1/apply", s.requireAPIKey(s.applyPolicies))
	m.HandleFunc("POST /api/v1/sync/conntrack", s.requireAPIKey(s.syncConntrackInbound))
	m.HandleFunc("GET /api/v1/sync/conntrack", s.requireAPIKey(s.syncConntrackOutbound))
	m.HandleFunc("POST /api/v1/upgrade", s.requireAPIKey(s.upgradeFirmware))
	m.HandleFunc("POST /api/v1/rollback", s.requireAPIKey(s.rollbackFirmware))
	m.HandleFunc("GET /api/v1/upgrade/status", s.requireAPIKey(s.upgradeStatus))
	m.HandleFunc("GET /api/v1/sdwan/status", s.requireAPIKey(s.sdwanStatus))
	m.HandleFunc("GET /api/v1/sdwan/links", s.requireAPIKey(s.sdwanLinks))
	m.HandleFunc("POST /api/v1/sdwan/links", s.requireAPIKey(s.sdwanCreateLink))
	m.HandleFunc("GET /api/v1/sdwan/links/", s.requireAPIKey(s.sdwanGetLink))
	m.HandleFunc("PUT /api/v1/sdwan/links/", s.requireAPIKey(s.sdwanUpdateLink))
	m.HandleFunc("DELETE /api/v1/sdwan/links/", s.requireAPIKey(s.sdwanDeleteLink))
	m.HandleFunc("POST /api/v1/sdwan/routes", s.requireAPIKey(s.sdwanAddRoute))
	m.HandleFunc("GET /api/v1/sdwan/routes", s.requireAPIKey(s.sdwanRoutes))
	m.HandleFunc("POST /api/v1/sdwan/start", s.requireAPIKey(s.sdwanStart))
	m.HandleFunc("POST /api/v1/sdwan/stop", s.requireAPIKey(s.sdwanStop))
	m.HandleFunc("/healthz", s.healthz)
}

// ListenAndServe starts the HTTP server and blocks.
func (s *Server) ListenAndServe() error {
	return http.ListenAndServe(s.listen, s.mux)
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// requireAPIKey enforces X-API-Key authentication per Q25.
func (s *Server) requireAPIKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-API-Key")
		if key == "" {
			writeError(w, http.StatusUnauthorized, "missing X-API-Key header")
			return
		}
		if !s.store.ValidAPIKey(key) {
			writeError(w, http.StatusUnauthorized, "invalid API key")
			return
		}
		next(w, r)
	}
}

// policyID extracts the policy ID from a path like /api/v1/policies/foo.
func policyID(path string) (string, bool) {
	rest := strings.TrimPrefix(path, "/api/v1/policies/")
	if rest == path {
		return "", false
	}
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// --- policy CRUD ---

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	pl := s.store.Policies()
	out := make([]policyAPI, 0, len(pl))
	for _, p := range pl {
		out = append(out, toAPI(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": out, "count": len(out)})
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	var req policyAPI
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	p, err := fromAPI(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if p.ID == "" {
		writeError(w, http.StatusBadRequest, "id is required")
		return
	}
	if err := s.store.CreatePolicy(p); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, toAPI(p))
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := policyID(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	p, ok := s.store.GetPolicy(id)
	if !ok {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	writeJSON(w, http.StatusOK, toAPI(p))
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := policyID(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	var req policyAPI
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	p, err := fromAPI(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.ID = id
	if err := s.store.UpdatePolicy(id, p); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toAPI(p))
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := policyID(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	if err := s.store.DeletePolicy(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) applyPolicies(w http.ResponseWriter, r *http.Request) {
	pl := s.store.Policies()
	cmds := s.renderer.Commands(pl)
	out := map[string]any{
		"commands": cmds,
		"count":    len(cmds),
		"applied":  s.apply,
	}
	if s.apply {
		if err := nftApply(cmds); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("apply failed: %v", err))
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// upgradeFirmware triggers an A/B firmware upgrade.
// Expects JSON body: {"image": "/path/to/firmware.img"}
func (s *Server) upgradeFirmware(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image string `json:"image"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Image == "" {
		writeError(w, http.StatusBadRequest, "image path is required")
		return
	}
	if err := s.upgrade.Upgrade(req.Image); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.upgrade.Status())
}

// rollbackFirmware rolls back to the previous A/B partition.
func (s *Server) rollbackFirmware(w http.ResponseWriter, r *http.Request) {
	if err := s.upgrade.Rollback(); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.upgrade.Status())
}

// upgradeStatus returns the current A/B upgrade status.
func (s *Server) upgradeStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.upgrade.Status())
}

// syncConntrackInbound receives a conntrack table from the HA master and
// restores it locally (ADR 0006).
func (s *Server) syncConntrackInbound(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Conntrack *ha.ConntrackTable `json:"conntrack"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Conntrack == nil {
		writeError(w, http.StatusBadRequest, "conntrack is required")
		return
	}
	if err := ha.RestoreConntrack(req.Conntrack); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("restore conntrack failed: %v", err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// syncConntrackOutbound dumps the local conntrack table for the HA backup to pull.
func (s *Server) syncConntrackOutbound(w http.ResponseWriter, r *http.Request) {
	ct, err := ha.DumpConntrack()
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("dump conntrack failed: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"conntrack": ct})
}

// sdwanStatus returns overall SD-WAN status.
func (s *Server) sdwanStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.sdwan.Status())
}

// sdwanLinks returns all WAN links.
func (s *Server) sdwanLinks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"links": s.sdwan.Links()})
}

// sdwanCreateLink creates a new WAN link.
func (s *Server) sdwanCreateLink(w http.ResponseWriter, r *http.Request) {
	var req sdwan.Link
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.sdwan.CreateLink(&req); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, &req)
}

// sdwanGetLink returns a single WAN link.
func (s *Server) sdwanGetLink(w http.ResponseWriter, r *http.Request) {
	id, ok := linkID(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "link not found")
		return
	}
	l, ok := s.sdwan.GetLink(id)
	if !ok {
		writeError(w, http.StatusNotFound, "link not found")
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// sdwanUpdateLink updates a WAN link.
func (s *Server) sdwanUpdateLink(w http.ResponseWriter, r *http.Request) {
	id, ok := linkID(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "link not found")
		return
	}
	var req sdwan.Link
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.sdwan.UpdateLink(id, &req); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, &req)
}

// sdwanDeleteLink deletes a WAN link.
func (s *Server) sdwanDeleteLink(w http.ResponseWriter, r *http.Request) {
	id, ok := linkID(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "link not found")
		return
	}
	if err := s.sdwan.DeleteLink(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// sdwanAddRoute adds a route rule.
func (s *Server) sdwanAddRoute(w http.ResponseWriter, r *http.Request) {
	var req sdwan.RouteRule
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.sdwan.AddRoute(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, &req)
}

// sdwanRoutes returns all route rules.
func (s *Server) sdwanRoutes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"routes": s.sdwan.Routes()})
}

// sdwanStart starts health checking.
func (s *Server) sdwanStart(w http.ResponseWriter, r *http.Request) {
	if err := s.sdwan.Start(); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"running": true})
}

// sdwanStop stops health checking.
func (s *Server) sdwanStop(w http.ResponseWriter, r *http.Request) {
	if err := s.sdwan.Stop(); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"running": false})
}

// linkID extracts the link ID from a path like /api/v1/sdwan/links/foo.
func linkID(path string) (string, bool) {
	rest := strings.TrimPrefix(path, "/api/v1/sdwan/links/")
	if rest == path {
		return "", false
	}
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

// --- policy model conversion ---

func toAPI(p *policy.Policy) policyAPI {
	return policyAPI{
		ID:       p.ID,
		Name:     p.Name,
		SrcZone:  p.SrcZone,
		DstZone:  p.DstZone,
		SrcAddr:  addressListToStrings(p.SrcAddr),
		DstAddr:  addressListToStrings(p.DstAddr),
		Service:  serviceListToStrings(p.Service),
		Action:   string(p.Action),
		Log:      p.Log,
		Enabled:  p.Enabled,
		Schedule: p.Schedule,
		NATMode:  string(p.NATMode),
	}
}

func fromAPI(a policyAPI) (*policy.Policy, error) {
	p := &policy.Policy{
		ID:       a.ID,
		Name:     a.Name,
		SrcZone:  a.SrcZone,
		DstZone:  a.DstZone,
		Action:   policy.Action(a.Action),
		Log:      a.Log,
		Enabled:  a.Enabled,
		Schedule: a.Schedule,
		NATMode:  policy.NATMode(a.NATMode),
	}
	for _, s := range a.SrcAddr {
		if strings.Contains(s, "/") {
			p.SrcAddr = append(p.SrcAddr, policy.InlineCIDR(s))
		} else {
			p.SrcAddr = append(p.SrcAddr, &policy.Address{Name: s, Value: s, Inline: true})
		}
	}
	for _, s := range a.DstAddr {
		if strings.Contains(s, "/") {
			p.DstAddr = append(p.DstAddr, policy.InlineCIDR(s))
		} else {
			p.DstAddr = append(p.DstAddr, &policy.Address{Name: s, Value: s, Inline: true})
		}
	}
	for _, s := range a.Service {
		svc, err := parseService(s)
		if err != nil {
			return nil, err
		}
		p.Service = append(p.Service, svc)
	}
	return p, nil
}

func parseService(s string) (*policy.Service, error) {
	if strings.EqualFold(s, "all") {
		return policy.AnyService(), nil
	}
	if strings.Contains(s, "/") {
		parts := strings.SplitN(s, "/", 2)
		proto := policy.ServiceProtocol(strings.ToLower(parts[0]))
		var ports []uint16
		for _, p := range strings.Split(parts[1], ",") {
			var port uint16
			if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &port); err != nil {
				return nil, fmt.Errorf("invalid port: %s", p)
			}
			ports = append(ports, port)
		}
		return &policy.Service{
			Protocol:   proto,
			PortRanges: policy.PortsToRanges(ports),
			Inline:     true,
		}, nil
	}
	return &policy.Service{Name: s, Inline: true}, nil
}

func addressListToStrings(addrs []*policy.Address) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

func serviceListToStrings(services []*policy.Service) []string {
	out := make([]string, 0, len(services))
	for _, s := range services {
		out = append(out, s.String())
	}
	return out
}

// nftApply executes nftables commands by piping them to `nft -f -`.
// Replaceable in tests.
var nftApply = func(cmds []string) error {
	if len(cmds) == 0 {
		return nil
	}
	input := strings.Join(cmds, "\n") + "\n"
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(input)
	return cmd.Run()
}
