package schedule

import (
	"errors"
	"sort"
	"sync"
	"time"
)

// ScheduleType is the type of schedule recurrence.
type ScheduleType string

const (
	// ScheduleTypeOneoff is active once between Start and End.
	ScheduleTypeOneoff ScheduleType = "oneoff"
	// ScheduleTypeRecurring is active weekly on the listed weekdays.
	ScheduleTypeRecurring ScheduleType = "recurring"
)

// ErrNotFound is returned when a schedule ID does not exist.
var ErrNotFound = errors.New("schedule not found")

// ErrDuplicate is returned when a schedule ID already exists.
var ErrDuplicate = errors.New("schedule already exists")

// Schedule is a time window during which a referenced object (e.g. a firewall
// policy) is considered active.
type Schedule struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Type     ScheduleType   `json:"type"`
	Start    time.Time      `json:"start"`
	End      time.Time      `json:"end"`
	Weekdays []time.Weekday `json:"weekdays"`
	Timezone string         `json:"timezone"` // IANA name, empty = local
	Enabled  bool           `json:"enabled"`
}

// location returns the time.Location for the schedule, falling back to local.
func (s *Schedule) location() *time.Location {
	if s.Timezone == "" {
		return time.Local
	}
	loc, err := time.LoadLocation(s.Timezone)
	if err != nil {
		return time.Local
	}
	return loc
}

// IsActive returns true if the schedule is active at the given time.
func (s *Schedule) IsActive(now time.Time) bool {
	if !s.Enabled {
		return false
	}
	loc := s.location()
	now = now.In(loc)

	switch s.Type {
	case ScheduleTypeOneoff:
		start := s.Start.In(loc)
		end := s.End.In(loc)
		return !now.Before(start) && !now.After(end)
	case ScheduleTypeRecurring:
		// weekday must match
		if !weekdayContains(s.Weekdays, now.Weekday()) {
			return false
		}
		// time-of-day must fall within start/end window
		start := s.Start.In(loc)
		end := s.End.In(loc)
		nowTOD := time.Date(0, 0, 0, now.Hour(), now.Minute(), now.Second(), now.Nanosecond(), loc)
		startTOD := time.Date(0, 0, 0, start.Hour(), start.Minute(), start.Second(), start.Nanosecond(), loc)
		endTOD := time.Date(0, 0, 0, end.Hour(), end.Minute(), end.Second(), end.Nanosecond(), loc)
		return !nowTOD.Before(startTOD) && !nowTOD.After(endTOD)
	default:
		return false
	}
}

// weekdayContains reports whether w is in the list.
func weekdayContains(list []time.Weekday, w time.Weekday) bool {
	for _, d := range list {
		if d == w {
			return true
		}
	}
	return false
}

// Scheduler holds a set of named schedules.
type Scheduler struct {
	mu   sync.RWMutex
	items map[string]*Schedule
}

// NewScheduler creates an empty schedule store.
func NewScheduler() *Scheduler {
	return &Scheduler{items: make(map[string]*Schedule)}
}

// AddSchedule inserts a schedule. Returns ErrDuplicate if ID exists.
func (s *Scheduler) AddSchedule(sched *Schedule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if sched.ID == "" {
		return errors.New("schedule id required")
	}
	if _, exists := s.items[sched.ID]; exists {
		return ErrDuplicate
	}
	s.items[sched.ID] = sched
	return nil
}

// RemoveSchedule deletes a schedule by ID. Returns ErrNotFound if missing.
func (s *Scheduler) RemoveSchedule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.items[id]; !exists {
		return ErrNotFound
	}
	delete(s.items, id)
	return nil
}

// EnableSchedule enables or disables a schedule. Returns ErrNotFound if missing.
func (s *Scheduler) EnableSchedule(id string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sched, exists := s.items[id]
	if !exists {
		return ErrNotFound
	}
	sched.Enabled = enabled
	return nil
}

// GetSchedule returns a schedule by ID. Returns (nil, false) if missing.
func (s *Scheduler) GetSchedule(id string) (*Schedule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sched, exists := s.items[id]
	return sched, exists
}

// ListSchedules returns all schedules sorted by ID.
func (s *Scheduler) ListSchedules() []*Schedule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]*Schedule, 0, len(s.items))
	for _, sched := range s.items {
		out = append(out, sched)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountSchedules returns the number of schedules.
func (s *Scheduler) CountSchedules() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.items)
}

// IsActive reports whether schedule id is active at time now.
// Returns (false, ErrNotFound) if the schedule does not exist.
func (s *Scheduler) IsActive(id string, now time.Time) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sched, exists := s.items[id]
	if !exists {
		return false, ErrNotFound
	}
	return sched.IsActive(now), nil
}

// IsActiveNow reports whether schedule id is active right now.
// Returns (false, ErrNotFound) if the schedule does not exist.
func (s *Scheduler) IsActiveNow(id string) (bool, error) {
	return s.IsActive(id, time.Now())
}
