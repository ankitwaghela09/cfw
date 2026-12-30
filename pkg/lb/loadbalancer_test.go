package lb

import (
	"testing"
)

func TestLBAddRemoveBackend(t *testing.T) {
	lb := NewLoadBalancer(Config{Enabled: true})

	lb.AddBackend(&Backend{ID: "b1", Name: "b1", Address: "10.0.0.1:80", Weight: 100, Enabled: true, Healthy: true})
	if lb.Count() != 1 {
		t.Fatal("expected 1 backend")
	}

	lb.RemoveBackend("b1")
	if lb.Count() != 0 {
		t.Fatal("expected 0 backends after removal")
	}
}

func TestLBSelectBackend(t *testing.T) {
	lb := NewLoadBalancer(Config{Enabled: true, Algorithm: AlgorithmLeastConnections})

	lb.AddBackend(&Backend{ID: "b1", Name: "b1", Address: "10.0.0.1:80", Weight: 100, Enabled: true, Healthy: true, ActiveConns: 10})
	lb.AddBackend(&Backend{ID: "b2", Name: "b2", Address: "10.0.0.2:80", Weight: 100, Enabled: true, Healthy: true, ActiveConns: 5})

	b := lb.SelectBackend()
	if b == nil || b.ID != "b2" {
		t.Fatalf("expected b2 (least connections), got %+v", b)
	}
}

func TestLBSetBackendHealth(t *testing.T) {
	lb := NewLoadBalancer(Config{Enabled: true})
	lb.AddBackend(&Backend{ID: "b1", Name: "b1", Address: "10.0.0.1:80", Weight: 100, Enabled: true, Healthy: true})

	lb.SetBackendHealth("b1", false)
	if lb.SelectBackend() != nil {
		t.Fatal("expected nil when no healthy backends")
	}

	lb.SetBackendHealth("b1", true)
	if lb.SelectBackend() == nil {
		t.Fatal("expected healthy backend to be selectable")
	}
}
