package sdwan

import (
	"testing"
)

func TestSelectorBestLatency(t *testing.T) {
	links := []*Link{
		{ID: "a", Name: "a", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp,
			Metrics: &LinkMetrics{LatencyMS: 50, PacketLoss: 5}},
		{ID: "b", Name: "b", Interface: "eth1", Gateway: "10.0.0.2", Enabled: true, Status: LinkStatusUp,
			Metrics: &LinkMetrics{LatencyMS: 20, PacketLoss: 10}},
		{ID: "c", Name: "c", Interface: "eth2", Gateway: "10.0.0.3", Enabled: true, Status: LinkStatusUp,
			Metrics: &LinkMetrics{LatencyMS: 10, PacketLoss: 2}},
	}
	ls := NewLinkSelector(BestLatency, links)
	best := ls.Select("traffic")
	if best == nil || best.ID != "c" {
		t.Fatalf("expected link c (lowest latency), got %+v", best)
	}
}

func TestSelectorLeastLoss(t *testing.T) {
	links := []*Link{
		{ID: "a", Name: "a", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp,
			Metrics: &LinkMetrics{LatencyMS: 50, PacketLoss: 5}},
		{ID: "b", Name: "b", Interface: "eth1", Gateway: "10.0.0.2", Enabled: true, Status: LinkStatusUp,
			Metrics: &LinkMetrics{LatencyMS: 100, PacketLoss: 1}},
	}
	ls := NewLinkSelector(LeastLoss, links)
	best := ls.Select("traffic")
	if best == nil || best.ID != "b" {
		t.Fatalf("expected link b (lowest loss), got %+v", best)
	}
}

func TestSelectorRoundRobin(t *testing.T) {
	links := []*Link{
		{ID: "a", Name: "a", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp},
		{ID: "b", Name: "b", Interface: "eth1", Gateway: "10.0.0.2", Enabled: true, Status: LinkStatusUp},
	}
	ls := NewLinkSelector(RoundRobin, links)
	first := ls.Select("traffic")
	second := ls.Select("traffic")
	third := ls.Select("traffic")
	if first.ID != "a" || second.ID != "b" || third.ID != "a" {
		t.Fatalf("expected round-robin a,b,a, got %s,%s,%s", first.ID, second.ID, third.ID)
	}
}

func TestSelectorPrimaryBackup(t *testing.T) {
	links := []*Link{
		{ID: "a", Name: "a", Interface: "eth0", Gateway: "10.0.0.1", Enabled: true, Status: LinkStatusUp, Weight: 10},
		{ID: "b", Name: "b", Interface: "eth1", Gateway: "10.0.0.2", Enabled: true, Status: LinkStatusUp, Weight: 100},
	}
	ls := NewLinkSelector(PrimaryBackup, links)
	best := ls.Select("traffic")
	if best == nil || best.ID != "b" {
		t.Fatalf("expected link b (highest weight), got %+v", best)
	}
}

func TestSelectorNoHealthyLinks(t *testing.T) {
	links := []*Link{
		{ID: "a", Name: "a", Interface: "eth0", Gateway: "10.0.0.1", Enabled: false},
	}
	ls := NewLinkSelector(BestLatency, links)
	if ls.Select("traffic") != nil {
		t.Fatal("expected nil when no healthy links")
	}
}

func TestSelectorEmptyLinks(t *testing.T) {
	ls := NewLinkSelector(BestLatency, nil)
	if ls.Select("traffic") != nil {
		t.Fatal("expected nil when no links")
	}
}

func TestStrategyFromString(t *testing.T) {
	s, err := StrategyFromString("best_latency")
	if err != nil || s != BestLatency {
		t.Fatalf("expected best_latency, got %s %v", s, err)
	}
	s, err = StrategyFromString("primary_backup")
	if err != nil || s != PrimaryBackup {
		t.Fatalf("expected primary_backup, got %s %v", s, err)
	}
	_, err = StrategyFromString("bogus")
	if err == nil {
		t.Fatal("expected error for unknown strategy")
	}
}

func TestHealthyLinksFiltersDisabled(t *testing.T) {
	ls := NewLinkSelector(BestLatency, []*Link{
		{ID: "a", Name: "a", Interface: "eth0", Gateway: "10.0.0.1", Enabled: false},
		{ID: "b", Name: "b", Interface: "eth1", Gateway: "10.0.0.2", Enabled: true, Status: LinkStatusDown},
	})
	if ls.Select("traffic") != nil {
		t.Fatal("expected nil when all links disabled/down")
	}
}
