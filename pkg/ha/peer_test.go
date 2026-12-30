package ha

import (
	"testing"
	"time"
)

func TestPeerValidate(t *testing.T) {
	p := &Peer{ID: "p1", Address: "10.0.0.1", Role: RoleActive}
	if err := p.Validate(); err != nil {
		t.Fatalf("expected valid peer, got: %v", err)
	}

	p.ID = ""
	if err := p.Validate(); err == nil {
		t.Fatal("expected error for empty ID")
	}
	p.ID = "p1"
	p.Address = "not-an-ip"
	if err := p.Validate(); err == nil {
		t.Fatal("expected error for invalid address")
	}
	p.Address = "10.0.0.1"
	p.Role = "bogus"
	if err := p.Validate(); err == nil {
		t.Fatal("expected error for invalid role")
	}
}

func TestPeerIsHealthy(t *testing.T) {
	p := &Peer{LastSeen: time.Now()}
	if !p.IsHealthy(time.Minute) {
		t.Fatal("expected healthy within threshold")
	}
	p.LastSeen = time.Now().Add(-time.Hour)
	if p.IsHealthy(time.Minute) {
		t.Fatal("expected unhealthy outside threshold")
	}
}

func TestNewPair(t *testing.T) {
	pair := NewPair("fw1", "10.0.0.1", "fw2", "10.0.0.2", "10.0.0.100", 42)
	if pair.Local.ID != "fw1" || pair.Local.Role != RoleActive {
		t.Fatalf("expected local active, got %+v", pair.Local)
	}
	if pair.Remote.ID != "fw2" || pair.Remote.Role != RolePassive {
		t.Fatalf("expected remote passive, got %+v", pair.Remote)
	}
	if pair.Local.VIP != "10.0.0.100" || pair.Remote.VIP != "10.0.0.100" {
		t.Fatal("expected both peers to share the VIP")
	}
	if pair.VRouter != 42 {
		t.Fatalf("expected vrouter 42, got %d", pair.VRouter)
	}
	if pair.Local.Priority <= pair.Remote.Priority {
		t.Fatal("expected active peer to have higher priority")
	}
}

func TestPairString(t *testing.T) {
	pair := NewPair("fw1", "10.0.0.1", "fw2", "10.0.0.2", "10.0.0.100", 42)
	s := pair.String()
	if !stringsContains(s, "fw1") || !stringsContains(s, "fw2") {
		t.Fatalf("expected pair string to include both peers, got %s", s)
	}
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
