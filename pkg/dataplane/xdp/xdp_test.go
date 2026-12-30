package xdp

import (
	"errors"
	"net"
	"testing"
)

func TestNewDataplaneReturnsErrorOnNonLinux(t *testing.T) {
	// On non-Linux (this test host), NewDataplane should return ErrNotSupported.
	_, err := NewDataplane()
	if err == nil {
		t.Fatal("expected ErrNotSupported on non-Linux platform")
	}
	if !errors.Is(err, ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got: %v", err)
	}
}

func TestActionString(t *testing.T) {
	tests := []struct {
		action Action
		want   string
	}{
		{ActionAbort, "abort"},
		{ActionDrop, "drop"},
		{ActionPass, "pass"},
		{ActionTX, "tx"},
		{ActionRedirect, "redirect"},
		{Action(99), "unknown(99)"},
	}
	for _, tt := range tests {
		if got := tt.action.String(); got != tt.want {
			t.Errorf("Action(%d).String() = %q, want %q", uint32(tt.action), got, tt.want)
		}
	}
}

func TestStatsRecordAndSnapshot(t *testing.T) {
	s := NewStats()

	s.Record(ActionDrop, 100)
	s.Record(ActionPass, 200)
	s.Record(ActionTX, 300)
	s.Record(ActionRedirect, 400)

	st := s.Snapshot()
	if st.PacketsTotal != 4 {
		t.Fatalf("expected 4 total packets, got %d", st.PacketsTotal)
	}
	if st.PacketsDropped != 1 {
		t.Fatalf("expected 1 dropped, got %d", st.PacketsDropped)
	}
	if st.PacketsPassed != 1 {
		t.Fatalf("expected 1 passed, got %d", st.PacketsPassed)
	}
	if st.PacketsTX != 1 {
		t.Fatalf("expected 1 tx, got %d", st.PacketsTX)
	}
	if st.PacketsRedirected != 1 {
		t.Fatalf("expected 1 redirected, got %d", st.PacketsRedirected)
	}
	if st.BytesTotal != 1000 {
		t.Fatalf("expected 1000 bytes, got %d", st.BytesTotal)
	}
}

func TestStatsSnapshotIsIndependent(t *testing.T) {
	s := NewStats()
	s.Record(ActionDrop, 50)

	st1 := s.Snapshot()
	st1.PacketsDropped = 999

	st2 := s.Snapshot()
	if st2.PacketsDropped != 1 {
		t.Fatal("expected snapshot to be independent copy")
	}
}

func TestRuleMatch(t *testing.T) {
	r := &Rule{
		ID:      "r1",
		Match:   []Match{{Field: MatchFieldSrcIP, Operator: "==", Value: "10.0.0.5"}},
		Action:  ActionDrop,
		Enabled: true,
	}

	if r.ID != "r1" {
		t.Fatalf("expected ID r1, got %s", r.ID)
	}
	if len(r.Match) != 1 {
		t.Fatalf("expected 1 match, got %d", len(r.Match))
	}
	if r.Match[0].Field != MatchFieldSrcIP {
		t.Fatalf("expected field src_ip, got %s", r.Match[0].Field)
	}
	if r.Action != ActionDrop {
		t.Fatalf("expected action drop, got %s", r.Action)
	}
	if !r.Enabled {
		t.Fatal("expected rule enabled")
	}
}

func TestNewStats(t *testing.T) {
	s := NewStats()
	st := s.Snapshot()
	if st.PacketsTotal != 0 {
		t.Fatalf("expected 0 total, got %d", st.PacketsTotal)
	}
	if st.ProgramsLoaded != 0 {
		t.Fatalf("expected 0 programs loaded, got %d", st.ProgramsLoaded)
	}
}

func TestParseIP(t *testing.T) {
	ip := ParseIP("10.0.0.1")
	if ip == nil {
		t.Fatal("expected parsed IP")
	}
	if ip.String() != "10.0.0.1" {
		t.Fatalf("expected 10.0.0.1, got %s", ip.String())
	}

	if ParseIP("not-an-ip") != nil {
		t.Fatal("expected nil for invalid IP")
	}
}

func TestMatchIPValue(t *testing.T) {
	ip := net.ParseIP("192.168.1.1")
	if MatchIPValue(ip) != "192.168.1.1" {
		t.Fatalf("expected 192.168.1.1, got %s", MatchIPValue(ip))
	}
}

func TestMatchConstants(t *testing.T) {
	if MatchFieldSrcIP != "src_ip" {
		t.Fatalf("expected src_ip, got %s", MatchFieldSrcIP)
	}
	if MatchFieldDstIP != "dst_ip" {
		t.Fatalf("expected dst_ip, got %s", MatchFieldDstIP)
	}
	if MatchFieldSrcPort != "src_port" {
		t.Fatalf("expected src_port, got %s", MatchFieldSrcPort)
	}
	if MatchFieldDstPort != "dst_port" {
		t.Fatalf("expected dst_port, got %s", MatchFieldDstPort)
	}
	if MatchFieldProtocol != "protocol" {
		t.Fatalf("expected protocol, got %s", MatchFieldProtocol)
	}
	if MatchFieldIface != "interface" {
		t.Fatalf("expected interface, got %s", MatchFieldIface)
	}
}
