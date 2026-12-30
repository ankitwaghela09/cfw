package dos

import (
	"errors"
	"net"
	"testing"
	"time"
)

func parseIP(t *testing.T, s string) net.IP {
	t.Helper()
	ip := net.ParseIP(s)
	if ip == nil {
		t.Fatalf("invalid ip %q", s)
	}
	return ip
}

func mustProfile(t *testing.T, id string) *DoSProfile {
	t.Helper()
	return &DoSProfile{
		ID:      id,
		Name:    id,
		Enabled: true,
	}
}

func TestEngineAddGetRemove(t *testing.T) {
	e := NewEngine()

	p := mustProfile(t, "dos-1")
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}
	if err := e.AddProfile(p); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if e.CountProfiles() != 1 {
		t.Fatalf("expected 1 profile, got %d", e.CountProfiles())
	}

	got, ok := e.GetProfile("dos-1")
	if !ok || got.ID != "dos-1" {
		t.Fatal("expected to get profile dos-1")
	}

	if err := e.RemoveProfile("dos-1"); err != nil {
		t.Fatalf("remove profile: %v", err)
	}
	if e.CountProfiles() != 0 {
		t.Fatalf("expected 0 profiles after removal, got %d", e.CountProfiles())
	}
	if err := e.RemoveProfile("dos-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestEngineEnableDisable(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	if err := e.EnableProfile("dos-1", false); err != nil {
		t.Fatalf("disable profile: %v", err)
	}
	got, ok := e.GetProfile("dos-1")
	if !ok || got.Enabled {
		t.Fatal("expected profile disabled")
	}

	if err := e.EnableProfile("dos-1", true); err != nil {
		t.Fatalf("enable profile: %v", err)
	}
	got, _ = e.GetProfile("dos-1")
	if !got.Enabled {
		t.Fatal("expected profile enabled")
	}

	if err := e.EnableProfile("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestEvaluateAllowWhenDisabled(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.Enabled = false
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	res, err := e.Evaluate("dos-1", PacketInfo{SrcIP: parseIP(t, "10.0.0.1"), Proto: "tcp"})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if res.Action != ActionAllow {
		t.Fatalf("expected allow when disabled, got %s", res.Action)
	}
}

func TestEvaluateAnomalyMalformed(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.Anomaly = AnomalyConfig{
		Enabled:         true,
		DetectMalformed: true,
		Action:          ActionBlock,
		BlockFor:        time.Minute,
	}
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	now := time.Now()
	res, err := e.Evaluate("dos-1", PacketInfo{
		SrcIP:       parseIP(t, "10.0.0.1"),
		Proto:       "tcp",
		IsMalformed: true,
		Timestamp:   now,
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if res.Action != ActionBlock {
		t.Fatalf("expected block for malformed, got %s", res.Action)
	}
	if res.Reason != "malformed packet" {
		t.Fatalf("expected reason 'malformed packet', got %q", res.Reason)
	}
	if !res.Blocked {
		t.Fatal("expected blocked true")
	}

	// source should now be blocked
	blocked, _ := e.IsBlocked("10.0.0.1", now.Add(time.Second))
	if !blocked {
		t.Fatal("expected source to be blocked")
	}
}

func TestEvaluateAnomalyInvalidFlags(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.Anomaly = AnomalyConfig{
		Enabled:            true,
		DetectInvalidFlags: true,
		Action:             ActionAlert,
	}
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	res, err := e.Evaluate("dos-1", PacketInfo{
		SrcIP:        parseIP(t, "10.0.0.2"),
		Proto:        "tcp",
		InvalidFlags: true,
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if res.Action != ActionAlert {
		t.Fatalf("expected alert for invalid flags, got %s", res.Action)
	}
	if res.Blocked {
		t.Fatal("expected not blocked for alert action")
	}
}

func TestEvaluateSynFlood(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.Floods = []FloodConfig{
		{Protocol: "tcp", Threshold: 3, Action: ActionBlock, BlockFor: time.Minute},
	}
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	now := time.Now()
	src := parseIP(t, "10.0.0.3")

	// First 3 SYN packets within threshold -> allow
	for i := 0; i < 3; i++ {
		res, err := e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "tcp", IsSYN: true, Timestamp: now})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if res.Action != ActionAllow {
			t.Fatalf("expected allow for packet %d, got %s", i, res.Action)
		}
	}

	// 4th SYN exceeds threshold -> block
	res, err := e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "tcp", IsSYN: true, Timestamp: now})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if res.Action != ActionBlock {
		t.Fatalf("expected block on flood, got %s", res.Action)
	}
	if res.Reason != "tcp flood" {
		t.Fatalf("expected reason 'tcp flood', got %q", res.Reason)
	}

	// source should now be blocked
	blocked, _ := e.IsBlocked("10.0.0.3", now.Add(time.Second))
	if !blocked {
		t.Fatal("expected source to be blocked after flood")
	}
}

func TestEvaluateUdpFloodDifferentProto(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.Floods = []FloodConfig{
		{Protocol: "udp", Threshold: 1, Action: ActionBlock},
	}
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	now := time.Now()
	src := parseIP(t, "10.0.0.4")

	// TCP packet should not trigger UDP flood
	res, err := e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "tcp", Timestamp: now})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if res.Action != ActionAllow {
		t.Fatalf("expected allow for tcp under udp flood profile, got %s", res.Action)
	}

	// First UDP within threshold -> allow
	res, _ = e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "udp", Timestamp: now})
	if res.Action != ActionAllow {
		t.Fatalf("expected allow for first udp, got %s", res.Action)
	}

	// Second UDP exceeds threshold -> block
	res, _ = e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "udp", Timestamp: now})
	if res.Action != ActionBlock {
		t.Fatalf("expected block on udp flood, got %s", res.Action)
	}
}

func TestEvaluateRateLimit(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.RateLimit = RateLimitConfig{
		Enabled:  true,
		MaxConns: 2,
		BlockFor: time.Minute,
	}
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	now := time.Now()
	src := parseIP(t, "10.0.0.5")

	// Record 2 packets manually via Evaluate (tcp + udp)
	e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "tcp", Timestamp: now})
	e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "udp", Timestamp: now})

	// 3rd packet exceeds max conns -> block
	res, err := e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "icmp", Timestamp: now})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if res.Action != ActionBlock {
		t.Fatalf("expected block on rate limit, got %s", res.Action)
	}
	if res.Reason != "rate limit exceeded" {
		t.Fatalf("expected reason 'rate limit exceeded', got %q", res.Reason)
	}
}

func TestEvaluateProfileNotFound(t *testing.T) {
	e := NewEngine()
	_, err := e.Evaluate("missing", PacketInfo{SrcIP: parseIP(t, "10.0.0.1")})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestInvalidThreshold(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.Floods = []FloodConfig{{Protocol: "tcp", Threshold: 0, Action: ActionBlock}}
	if err := e.AddProfile(p); err != ErrInvalidThreshold {
		t.Fatalf("expected ErrInvalidThreshold, got %v", err)
	}
}

func TestListProfilesSorted(t *testing.T) {
	e := NewEngine()
	for _, id := range []string{"c", "a", "b"} {
		p := mustProfile(t, id)
		if err := e.AddProfile(p); err != nil {
			t.Fatalf("add profile: %v", err)
		}
	}
	list := e.ListProfiles()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}

func TestClearBlocksAndRecent(t *testing.T) {
	e := NewEngine()
	p := mustProfile(t, "dos-1")
	p.Floods = []FloodConfig{{Protocol: "tcp", Threshold: 1, Action: ActionBlock, BlockFor: time.Minute}}
	if err := e.AddProfile(p); err != nil {
		t.Fatalf("add profile: %v", err)
	}

	now := time.Now()
	src := parseIP(t, "10.0.0.6")

	// 1st packet within threshold -> allow
	res, _ := e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "tcp", Timestamp: now})
	if res.Action != ActionAllow {
		t.Fatalf("expected allow for 1st packet, got %s", res.Action)
	}
	// 2nd packet exceeds threshold -> block
	res, _ = e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "tcp", Timestamp: now})
	if res.Action != ActionBlock {
		t.Fatalf("expected block for 2nd packet, got %s", res.Action)
	}

	blocked, _ := e.IsBlocked("10.0.0.6", now.Add(time.Second))
	if !blocked {
		t.Fatal("expected source blocked")
	}

	e.ClearBlocks()
	blocked, _ = e.IsBlocked("10.0.0.6", now.Add(time.Second))
	if blocked {
		t.Fatal("expected block cleared")
	}

	e.ClearRecent()
	// history cleared, re-evaluate allows again
	res, _ = e.Evaluate("dos-1", PacketInfo{SrcIP: src, Proto: "tcp", Timestamp: now.Add(time.Minute)})
	if res.Action != ActionAllow {
		t.Fatalf("expected allow after clear recent, got %s", res.Action)
	}
}
