package ha

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func hostPort(addr string) string {
	// "127.0.0.1:12345" -> "127.0.0.1"
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return addr
	}
	return addr[:idx]
}

func portOf(addr string) int {
	// "127.0.0.1:12345" -> 12345
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return 80
	}
	port, err := strconv.Atoi(addr[idx+1:])
	if err != nil {
		return 80
	}
	return port
}

func TestMonitorCheckHealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	m := NewMonitor("key", time.Second, time.Second)
	peer := &Peer{
		Address:   hostPort(srv.Listener.Addr().String()),
		HealthPort: portOf(srv.Listener.Addr().String()),
	}
	if !m.Check(peer) {
		t.Fatal("expected healthy check to pass")
	}
}

func TestMonitorCheckUnhealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	m := NewMonitor("key", time.Second, time.Second)
	peer := &Peer{
		Address:   hostPort(srv.Listener.Addr().String()),
		HealthPort: portOf(srv.Listener.Addr().String()),
	}
	if m.Check(peer) {
		t.Fatal("expected unhealthy check to fail")
	}
}

func TestMonitorCheckConnectionRefused(t *testing.T) {
	m := NewMonitor("key", time.Second, time.Second)
	peer := &Peer{Address: "127.0.0.1"}
	if m.Check(peer) {
		t.Fatal("expected connection-refused check to fail")
	}
}

func TestMonitorIntervals(t *testing.T) {
	m := NewMonitor("key", 3*time.Second, 9*time.Second)
	if m.Interval() != 3*time.Second {
		t.Fatalf("expected interval 3s, got %v", m.Interval())
	}
	if m.Threshold() != 9*time.Second {
		t.Fatalf("expected threshold 9s, got %v", m.Threshold())
	}
}
