package schedule

import (
	"errors"
	"testing"
	"time"
)

func mustSchedule(t *testing.T, id, name string, typ ScheduleType, start, end time.Time, weekdays []time.Weekday, tz string) *Schedule {
	t.Helper()
	return &Schedule{
		ID:       id,
		Name:     name,
		Type:     typ,
		Start:    start,
		End:      end,
		Weekdays: weekdays,
		Timezone: tz,
		Enabled:  true,
	}
}

func TestSchedulerAddGetRemove(t *testing.T) {
	s := NewScheduler()

	now := time.Now()
	start := now.Add(-time.Hour)
	end := now.Add(time.Hour)
	sched := mustSchedule(t, "sched-1", "Business Hours", ScheduleTypeRecurring, start, end, []time.Weekday{time.Monday, time.Wednesday, time.Friday}, "")

	if err := s.AddSchedule(sched); err != nil {
		t.Fatalf("add schedule: %v", err)
	}
	if err := s.AddSchedule(sched); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if s.CountSchedules() != 1 {
		t.Fatalf("expected 1 schedule, got %d", s.CountSchedules())
	}

	got, ok := s.GetSchedule("sched-1")
	if !ok || got.ID != "sched-1" {
		t.Fatal("expected to get schedule sched-1")
	}

	if err := s.RemoveSchedule("sched-1"); err != nil {
		t.Fatalf("remove schedule: %v", err)
	}
	if s.CountSchedules() != 0 {
		t.Fatalf("expected 0 schedules after removal, got %d", s.CountSchedules())
	}
	if err := s.RemoveSchedule("sched-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestSchedulerEnableDisable(t *testing.T) {
	s := NewScheduler()
	now := time.Now()
	sched := mustSchedule(t, "sched-1", "Always", ScheduleTypeOneoff, now.Add(-time.Hour), now.Add(time.Hour), nil, "")
	if err := s.AddSchedule(sched); err != nil {
		t.Fatalf("add schedule: %v", err)
	}

	if err := s.EnableSchedule("sched-1", false); err != nil {
		t.Fatalf("disable schedule: %v", err)
	}
	active, err := s.IsActive("sched-1", now)
	if err != nil {
		t.Fatalf("is active: %v", err)
	}
	if active {
		t.Fatal("expected inactive when disabled")
	}

	if err := s.EnableSchedule("sched-1", true); err != nil {
		t.Fatalf("enable schedule: %v", err)
	}
	active, err = s.IsActive("sched-1", now)
	if err != nil {
		t.Fatalf("is active: %v", err)
	}
	if !active {
		t.Fatal("expected active when enabled")
	}

	if err := s.EnableSchedule("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestIsActiveOneOff(t *testing.T) {
	s := NewScheduler()
	now := time.Now()
	sched := mustSchedule(t, "sched-1", "Window", ScheduleTypeOneoff, now.Add(-time.Hour), now.Add(time.Hour), nil, "")
	if err := s.AddSchedule(sched); err != nil {
		t.Fatalf("add schedule: %v", err)
	}

	// inside window
	active, err := s.IsActive("sched-1", now)
	if err != nil {
		t.Fatalf("is active: %v", err)
	}
	if !active {
		t.Fatal("expected active inside oneoff window")
	}

	// before window
	before := now.Add(-2 * time.Hour)
	active, _ = s.IsActive("sched-1", before)
	if active {
		t.Fatal("expected inactive before oneoff window")
	}

	// after window
	after := now.Add(2 * time.Hour)
	active, _ = s.IsActive("sched-1", after)
	if active {
		t.Fatal("expected inactive after oneoff window")
	}

	// missing schedule
	_, err = s.IsActive("missing", now)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestIsActiveRecurring(t *testing.T) {
	s := NewScheduler()
	// recurring Mon/Wed/Fri 09:00-17:00
	start := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	end := time.Date(2026, 1, 1, 17, 0, 0, 0, time.UTC)
	sched := mustSchedule(t, "sched-1", "Office Hours", ScheduleTypeRecurring, start, end, []time.Weekday{time.Monday, time.Wednesday, time.Friday}, "UTC")
	if err := s.AddSchedule(sched); err != nil {
		t.Fatalf("add schedule: %v", err)
	}

	// Monday 10:00 UTC -> active
	mon := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC) // Monday
	active, err := s.IsActive("sched-1", mon)
	if err != nil {
		t.Fatalf("is active: %v", err)
	}
	if !active {
		t.Fatal("expected active on Monday 10:00")
	}

	// Tuesday 10:00 UTC -> inactive (wrong weekday)
	tue := time.Date(2026, 1, 6, 10, 0, 0, 0, time.UTC) // Tuesday
	active, _ = s.IsActive("sched-1", tue)
	if active {
		t.Fatal("expected inactive on Tuesday")
	}

	// Monday 08:00 UTC -> inactive (before start)
	monEarly := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	active, _ = s.IsActive("sched-1", monEarly)
	if active {
		t.Fatal("expected inactive before start time")
	}

	// Monday 18:00 UTC -> inactive (after end)
	monLate := time.Date(2026, 1, 5, 18, 0, 0, 0, time.UTC)
	active, _ = s.IsActive("sched-1", monLate)
	if active {
		t.Fatal("expected inactive after end time")
	}
}

func TestIsActiveTimezone(t *testing.T) {
	s := NewScheduler()
	// 09:00-17:00 America/New_York
	start := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC) // Monday 09:00 UTC = 04:00 EST
	end := time.Date(2026, 1, 5, 17, 0, 0, 0, time.UTC)   // Monday 17:00 UTC = 12:00 EST
	sched := mustSchedule(t, "sched-1", "NY Hours", ScheduleTypeRecurring, start, end, []time.Weekday{time.Monday}, "America/New_York")
	if err := s.AddSchedule(sched); err != nil {
		t.Fatalf("add schedule: %v", err)
	}

	// Monday 14:00 UTC = 09:00 EST -> active (at start boundary in NY tz)
	nyActive := time.Date(2026, 1, 5, 14, 0, 0, 0, time.UTC)
	active, err := s.IsActive("sched-1", nyActive)
	if err != nil {
		t.Fatalf("is active: %v", err)
	}
	if !active {
		t.Fatal("expected active at 09:00 EST")
	}

	// Monday 08:00 UTC = 03:00 EST -> inactive
	nyInactive := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	active, _ = s.IsActive("sched-1", nyInactive)
	if active {
		t.Fatal("expected inactive at 03:00 EST")
	}
}

func TestListSchedulesSorted(t *testing.T) {
	s := NewScheduler()
	now := time.Now()
	for _, id := range []string{"c", "a", "b"} {
		sched := mustSchedule(t, id, id, ScheduleTypeOneoff, now, now.Add(time.Hour), nil, "")
		if err := s.AddSchedule(sched); err != nil {
			t.Fatalf("add schedule: %v", err)
		}
	}
	list := s.ListSchedules()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}
