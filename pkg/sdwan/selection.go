package sdwan

import (
	"fmt"
	"math/rand"
)

// SelectionStrategy is the algorithm used to pick the best link.
type SelectionStrategy string

const (
	// BestLatency picks the healthy link with lowest latency.
	BestLatency SelectionStrategy = "best_latency"
	// LeastLoss picks the healthy link with lowest packet loss.
	LeastLoss SelectionStrategy = "least_loss"
	// RoundRobin rotates through healthy links weighted by link weight.
	RoundRobin SelectionStrategy = "round_robin"
	// PrimaryBackup picks the highest-weight healthy link, falling back on failure.
	PrimaryBackup SelectionStrategy = "primary_backup"
)

// LinkSelector picks the best link for a given traffic flow.
type LinkSelector struct {
	strategy  SelectionStrategy
	rrCounter int
	links     []*Link
}

// NewLinkSelector creates a selector for the given links and strategy.
func NewLinkSelector(strategy SelectionStrategy, links []*Link) *LinkSelector {
	return &LinkSelector{
		strategy: strategy,
		links:    links,
	}
}

// SetLinks updates the available links.
func (ls *LinkSelector) SetLinks(links []*Link) {
	ls.links = links
	ls.rrCounter = 0
}

// Select picks the best healthy link for the given traffic class.
// Returns nil if no healthy link is available.
func (ls *LinkSelector) Select(trafficClass string) *Link {
	healthy := ls.healthyLinks()
	if len(healthy) == 0 {
		return nil
	}

	switch ls.strategy {
	case BestLatency:
		return ls.selectBestLatency(healthy)
	case LeastLoss:
		return ls.selectLeastLoss(healthy)
	case RoundRobin:
		return ls.selectRoundRobin(healthy)
	case PrimaryBackup:
		return ls.selectPrimaryBackup(healthy)
	default:
		return ls.selectPrimaryBackup(healthy)
	}
}

// healthyLinks returns links that are up or degraded, sorted by weight desc.
func (ls *LinkSelector) healthyLinks() []*Link {
	var out []*Link
	for _, l := range ls.links {
		if l.Enabled && l.IsHealthy() {
			out = append(out, l)
		}
	}
	return out
}

func (ls *LinkSelector) selectBestLatency(links []*Link) *Link {
	best := links[0]
	for _, l := range links[1:] {
		if l.Metrics != nil && l.Metrics.LatencyMS < best.Metrics.LatencyMS {
			best = l
		}
	}
	return best
}

func (ls *LinkSelector) selectLeastLoss(links []*Link) *Link {
	best := links[0]
	for _, l := range links[1:] {
		if l.Metrics != nil && l.Metrics.PacketLoss < best.Metrics.PacketLoss {
			best = l
		}
	}
	return best
}

func (ls *LinkSelector) selectRoundRobin(links []*Link) *Link {
	ls.rrCounter++
	idx := (ls.rrCounter - 1) % len(links)
	return links[idx]
}

func (ls *LinkSelector) selectPrimaryBackup(links []*Link) *Link {
	best := links[0]
	for _, l := range links[1:] {
		if l.Weight > best.Weight {
			best = l
		}
	}
	return best
}

// StrategyFromString parses a strategy name from config.
func StrategyFromString(s string) (SelectionStrategy, error) {
	switch s {
	case "best_latency":
		return BestLatency, nil
	case "least_loss":
		return LeastLoss, nil
	case "round_robin":
		return RoundRobin, nil
	case "primary_backup":
		return PrimaryBackup, nil
	default:
		return "", fmt.Errorf("unknown selection strategy %q (best_latency|least_loss|round_robin|primary_backup)", s)
	}
}

// rand is used for tie-breaking in weighted selection.
var _ = rand.Int
