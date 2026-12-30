package dnssplit

import (
	"errors"
	"net"
	"sort"
	"sync"
)

// ErrNotFound is returned when a view or record does not exist.
var ErrNotFound = errors.New("not found")

// ErrDuplicate is returned when a view ID already exists.
var ErrDuplicate = errors.New("duplicate id")

// ErrInvalid is returned when a view or record fails validation.
var ErrInvalid = errors.New("invalid dns config")

// Record is a single DNS record within a view.
type Record struct {
	Name    string `json:"name"`     // domain name, e.g. "example.com"
	Type    string `json:"type"`     // A, AAAA, CNAME
	Value   string `json:"value"`    // target IP or canonical name
	TTL     uint32 `json:"ttl"`      // time to live seconds
	Enabled bool   `json:"enabled"`
}

// TTLSeconds returns the record TTL (default 300 if unset).
func (r *Record) TTLSeconds() uint32 {
	if r.TTL == 0 {
		return 300
	}
	return r.TTL
}

// View is a split-horizon DNS view keyed by source zone/interface.
// The same domain can resolve to different values in different views.
type View struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Zone    string    `json:"zone"`       // source zone name this view applies to
	Records []*Record `json:"records"`    // DNS records in this view
	Default string    `json:"default"`    // default response if no record matches
	Enabled bool      `json:"enabled"`
}

// ViewManager holds split-horizon DNS views and their records.
type ViewManager struct {
	mu    sync.RWMutex
	views map[string]*View
}

// NewViewManager creates an empty split-horizon DNS view manager.
func NewViewManager() *ViewManager {
	return &ViewManager{views: make(map[string]*View)}
}

// ---- View CRUD ----

// AddView adds a DNS view. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (m *ViewManager) AddView(v *View) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := v.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.views[v.ID]; exists {
		return ErrDuplicate
	}
	m.views[v.ID] = v
	return nil
}

// RemoveView removes a view by ID. Returns ErrNotFound if missing.
func (m *ViewManager) RemoveView(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.views[id]; !exists {
		return ErrNotFound
	}
	delete(m.views, id)
	return nil
}

// EnableView enables or disables a view. Returns ErrNotFound if missing.
func (m *ViewManager) EnableView(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, exists := m.views[id]
	if !exists {
		return ErrNotFound
	}
	v.Enabled = enabled
	return nil
}

// GetView returns a view by ID. Returns (nil, false) if missing.
func (m *ViewManager) GetView(id string) (*View, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	v, exists := m.views[id]
	return v, exists
}

// ListViews returns all views sorted by ID.
func (m *ViewManager) ListViews() []*View {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*View, 0, len(m.views))
	for _, v := range m.views {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountViews returns the number of views.
func (m *ViewManager) CountViews() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.views)
}

// ---- Record management ----

// AddRecord adds a record to a view. Returns ErrNotFound if view missing,
// ErrDuplicate if a record with same name+type already exists in the view.
func (m *ViewManager) AddRecord(viewID string, r *Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, exists := m.views[viewID]
	if !exists {
		return ErrNotFound
	}
	if err := r.Validate(); err != nil {
		return ErrInvalid
	}
	for _, existing := range v.Records {
		if existing.Name == r.Name && existing.Type == r.Type {
			return ErrDuplicate
		}
	}
	v.Records = append(v.Records, r)
	return nil
}

// RemoveRecord removes a record (name+type) from a view.
func (m *ViewManager) RemoveRecord(viewID, name, rtype string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, exists := m.views[viewID]
	if !exists {
		return ErrNotFound
	}
	for j, r := range v.Records {
		if r.Name == name && r.Type == rtype {
			v.Records = append(v.Records[:j], v.Records[j+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

// EnableRecord enables or disables a record in a view.
func (m *ViewManager) EnableRecord(viewID, name, rtype string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, exists := m.views[viewID]
	if !exists {
		return ErrNotFound
	}
	for _, r := range v.Records {
		if r.Name == name && r.Type == rtype {
			r.Enabled = enabled
			return nil
		}
	}
	return ErrNotFound
}

// GetRecord returns a record by view, name, type. Returns (nil, false) if missing.
func (m *ViewManager) GetRecord(viewID, name, rtype string) (*Record, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	v, exists := m.views[viewID]
	if !exists {
		return nil, false
	}
	for _, r := range v.Records {
		if r.Name == name && r.Type == rtype {
			return r, true
		}
	}
	return nil, false
}

// ListRecords returns all records in a view sorted by name then type.
func (m *ViewManager) ListRecords(viewID string) ([]*Record, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	v, exists := m.views[viewID]
	if !exists {
		return nil, false
	}
	out := make([]*Record, 0, len(v.Records))
	out = append(out, v.Records...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Type < out[j].Type
	})
	return out, true
}

// CountRecords returns the number of records in a view.
func (m *ViewManager) CountRecords(viewID string) (int, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	v, exists := m.views[viewID]
	if !exists {
		return 0, false
	}
	return len(v.Records), true
}

// ---- Lookup ----

// Lookup resolves a name in the view matching the given source zone.
// Returns the first enabled matching record's value, or the view's default,
// or ("", false) if no view matches the zone / no record and no default.
// Type matching: if rtype is "A" or "AAAA", prefer matching type; fall back to any type for the name.
func (m *ViewManager) Lookup(zone, name, rtype string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Find the enabled view for this zone.
	var target *View
	for _, v := range m.views {
		if v.Enabled && v.Zone == zone {
			target = v
			break
		}
	}
	if target == nil {
		return "", false
	}

	// Exact name+type match (enabled only).
	for _, r := range target.Records {
		if r.Enabled && r.Name == name && r.Type == rtype {
			return r.Value, true
		}
	}

	// If looking for A/AAAA/CNAME, try any record with the same name (e.g. CNAME).
	if rtype == "A" || rtype == "AAAA" || rtype == "CNAME" {
		for _, r := range target.Records {
			if r.Enabled && r.Name == name {
				return r.Value, true
			}
		}
	}

	// Default fallback.
	if target.Default != "" {
		return target.Default, true
	}
	return "", false
}

// LookupForInterface resolves a name using the view bound to the source zone
// derived from an interface name. zoneMap maps interface names to zone names.
func (m *ViewManager) LookupForInterface(iface, name, rtype string, zoneMap map[string]string) (string, bool) {
	zone := zoneMap[iface]
	if zone == "" {
		return "", false
	}
	return m.Lookup(zone, name, rtype)
}

// Validate checks the View fields.
func (v *View) Validate() error {
	if v.ID == "" {
		return errors.New("id required")
	}
	if v.Zone == "" {
		return errors.New("zone required")
	}
	return nil
}

// Validate checks the Record fields.
func (r *Record) Validate() error {
	if r.Name == "" {
		return errors.New("name required")
	}
	switch r.Type {
	case "A", "AAAA", "CNAME", "":
	default:
		return errors.New("invalid record type")
	}
	if r.Value == "" {
		return errors.New("value required")
	}
	if (r.Type == "A" || r.Type == "") && net.ParseIP(r.Value) == nil {
		return errors.New("A record value must be an IP")
	}
	return nil
}
