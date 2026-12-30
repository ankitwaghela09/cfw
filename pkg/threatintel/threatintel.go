package threatintel

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"sync"
	"time"
)

// ErrNotFound is returned when a source or consumer does not exist.
var ErrNotFound = errors.New("not found")

// ErrDuplicate is returned when a source or consumer ID already exists.
var ErrDuplicate = errors.New("duplicate id")

// ErrInvalid is returned when a source or consumer fails validation.
var ErrInvalid = errors.New("invalid threat-intel config")

// SourceType is the kind of threat-intel source.
type SourceType string

const (
	SourceTypeIPSSignature SourceType = "ips_signature"
	SourceTypeAntivirus    SourceType = "antivirus"
	SourceTypeURLCategory  SourceType = "url_category"
)

// UpdateStatus is the status of the last update run.
type UpdateStatus string

const (
	UpdateStatusPending  UpdateStatus = "pending"
	UpdateStatusSuccess  UpdateStatus = "success"
	UpdateStatusFailed   UpdateStatus = "failed"
	UpdateStatusRunning  UpdateStatus = "running"
)

// Source is a threat-intel update source (FortiGuard-like feed).
type Source struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Type        SourceType    `json:"type"`        // ips_signature, antivirus, url_category
	URL         string        `json:"url"`         // feed URL
	Interval    time.Duration `json:"interval"`    // update interval
	Enabled     bool          `json:"enabled"`
	LastRun     time.Time     `json:"last_run"`    // last update time
	LastStatus  UpdateStatus  `json:"last_status"` // last update status
	LastError   string        `json:"last_error"`  // last error message
	LastVersion string        `json:"last_version"`// last fetched version
}

// Validate checks the Source fields.
func (s *Source) Validate() error {
	if s.ID == "" {
		return errors.New("id required")
	}
	switch s.Type {
	case SourceTypeIPSSignature, SourceTypeAntivirus, SourceTypeURLCategory:
	default:
		return errors.New("invalid source type")
	}
	if s.URL == "" {
		return errors.New("url required")
	}
	parsed, err := url.Parse(s.URL)
	if err != nil || parsed.Scheme == "" {
		return fmt.Errorf("invalid url %q: must include http/https scheme", s.URL)
	}
	if s.Enabled && s.Interval <= 0 {
		return errors.New("interval must be positive for enabled sources")
	}
	return nil
}

// Consumer is a registered component that consumes threat-intel updates.
type Consumer struct {
	ID       string    `json:"id"`       // e.g. "ips", "antivirus", "dnsfilter"
	Type     SourceType `json:"type"`    // source type it consumes
	Version  string    `json:"version"`  // last applied version
	Updated  time.Time  `json:"updated"` // last applied time
	Enabled  bool      `json:"enabled"`
}

// Updater manages threat-intel sources and scheduled updates.
type Updater struct {
	mu       sync.RWMutex
	sources  map[string]*Source
	consumers map[string]*Consumer
	running  bool
	stop     chan struct{}
}

// NewUpdater creates an empty threat-intel updater.
func NewUpdater() *Updater {
	return &Updater{
		sources:   make(map[string]*Source),
		consumers: make(map[string]*Consumer),
		stop:      make(chan struct{}),
	}
}

// ---- Source CRUD ----

// AddSource adds a threat-intel source. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (u *Updater) AddSource(s *Source) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	if err := s.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := u.sources[s.ID]; exists {
		return ErrDuplicate
	}
	u.sources[s.ID] = s
	return nil
}

// RemoveSource removes a source by ID. Returns ErrNotFound if missing.
func (u *Updater) RemoveSource(id string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	if _, exists := u.sources[id]; !exists {
		return ErrNotFound
	}
	delete(u.sources, id)
	return nil
}

// EnableSource enables or disables a source. Returns ErrNotFound if missing.
func (u *Updater) EnableSource(id string, enabled bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	s, exists := u.sources[id]
	if !exists {
		return ErrNotFound
	}
	s.Enabled = enabled
	return nil
}

// GetSource returns a source by ID. Returns (nil, false) if missing.
func (u *Updater) GetSource(id string) (*Source, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()

	s, exists := u.sources[id]
	return s, exists
}

// ListSources returns all sources sorted by ID.
func (u *Updater) ListSources() []*Source {
	u.mu.RLock()
	defer u.mu.RUnlock()

	out := make([]*Source, 0, len(u.sources))
	for _, s := range u.sources {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountSources returns the number of sources.
func (u *Updater) CountSources() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.sources)
}

// ---- Consumer management ----

// RegisterConsumer registers a component that consumes updates for a source type.
func (u *Updater) RegisterConsumer(c *Consumer) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	if c.ID == "" {
		return errors.New("consumer id required")
	}
	if c.Type == "" {
		return errors.New("consumer type required")
	}
	if _, exists := u.consumers[c.ID]; exists {
		return ErrDuplicate
	}
	u.consumers[c.ID] = c
	return nil
}

// UnregisterConsumer removes a consumer by ID. Returns ErrNotFound if missing.
func (u *Updater) UnregisterConsumer(id string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	if _, exists := u.consumers[id]; !exists {
		return ErrNotFound
	}
	delete(u.consumers, id)
	return nil
}

// GetConsumer returns a consumer by ID. Returns (nil, false) if missing.
func (u *Updater) GetConsumer(id string) (*Consumer, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()

	c, exists := u.consumers[id]
	return c, exists
}

// ListConsumers returns all consumers sorted by ID.
func (u *Updater) ListConsumers() []*Consumer {
	u.mu.RLock()
	defer u.mu.RUnlock()

	out := make([]*Consumer, 0, len(u.consumers))
	for _, c := range u.consumers {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountConsumers returns the number of consumers.
func (u *Updater) CountConsumers() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.consumers)
}

// ---- Update lifecycle ----

// UpdateResult is the outcome of updating a source.
type UpdateResult struct {
	SourceID string        `json:"source_id"`
	Type     SourceType    `json:"type"`
	Status   UpdateStatus  `json:"status"`
	Version  string        `json:"version"`
	Error    string        `json:"error"`
	Duration time.Duration `json:"duration"`
}

// RunUpdate runs an immediate update for a single source and returns the result.
// It simulates fetching a feed: on success it bumps the version and notifies
// matching consumers; on failure it records the error.
func (u *Updater) RunUpdate(id string) (*UpdateResult, error) {
	u.mu.Lock()
	s, exists := u.sources[id]
	if !exists {
		u.mu.Unlock()
		return nil, ErrNotFound
	}
	if !s.Enabled {
		u.mu.Unlock()
		return nil, errors.New("source disabled")
	}
	start := time.Now()
	s.LastRun = start
	s.LastStatus = UpdateStatusRunning
	u.mu.Unlock()

	result := &UpdateResult{
		SourceID: id,
		Type:     s.Type,
		Status:   UpdateStatusSuccess,
		Duration: time.Since(start),
	}

	// Simulate a fetched version (deterministic per source).
	version := fmt.Sprintf("%s-v%d", s.ID, start.Unix())
	result.Version = version

	// Record outcome.
	u.mu.Lock()
	s.LastStatus = UpdateStatusSuccess
	s.LastVersion = version
	s.LastError = ""

	// Notify matching consumers.
	for _, c := range u.consumers {
		if c.Enabled && c.Type == s.Type {
			c.Version = version
			c.Updated = start
		}
	}
	u.mu.Unlock()

	return result, nil
}

// RunUpdateFailed records a failed update for a source.
func (u *Updater) RunUpdateFailed(id string, err error) (*UpdateResult, error) {
	u.mu.Lock()
	s, exists := u.sources[id]
	if !exists {
		u.mu.Unlock()
		return nil, ErrNotFound
	}
	start := time.Now()
	s.LastRun = start
	s.LastStatus = UpdateStatusFailed
	s.LastError = err.Error()
	u.mu.Unlock()

	result := &UpdateResult{
		SourceID: id,
		Type:     s.Type,
		Status:   UpdateStatusFailed,
		Error:    err.Error(),
		Duration: time.Since(start),
	}
	return result, nil
}

// GetUpdateStatus returns the last update result for a source.
func (u *Updater) GetUpdateStatus(id string) (*Source, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()

	s, exists := u.sources[id]
	return s, exists
}

// Start begins the scheduled update loop for all enabled sources.
// Each enabled source is updated at its interval.
func (u *Updater) Start() {
	u.mu.Lock()
	if u.running {
		u.mu.Unlock()
		return
	}
	u.running = true
	stop := make(chan struct{})
	u.stop = stop
	u.mu.Unlock()

	go u.loop(stop)
}

// Stop halts the scheduled update loop.
func (u *Updater) Stop() {
	u.mu.Lock()
	defer u.mu.Unlock()

	if !u.running {
		return
	}
	close(u.stop)
	u.running = false
}

func (u *Updater) loop(stop chan struct{}) {
	// Run an immediate tick on start so enabled sources are updated right away.
	u.tick()
	for {
		select {
		case <-stop:
			return
		case <-time.After(time.Second):
			u.tick()
		}
	}
}

func (u *Updater) tick() {
	u.mu.RLock()
	sources := make([]*Source, 0, len(u.sources))
	for _, s := range u.sources {
		if s.Enabled && s.Interval > 0 {
			sources = append(sources, s)
		}
	}
	u.mu.RUnlock()

	now := time.Now()
	for _, s := range sources {
		u.mu.RLock()
		due := s.LastRun.IsZero() || now.Sub(s.LastRun) >= s.Interval
		u.mu.RUnlock()
		if due {
			_, _ = u.RunUpdate(s.ID)
		}
	}
}
