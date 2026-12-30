package observability

import (
	"testing"
)

func TestMetricsCounter(t *testing.T) {
	r := NewRegistry()

	r.Counter("cfw_policy_hits", map[string]string{"policy": "p1", "action": "accept"}, 1)
	r.Counter("cfw_policy_hits", map[string]string{"policy": "p1", "action": "accept"}, 2)
	r.Counter("cfw_policy_hits", map[string]string{"policy": "p1", "action": "deny"}, 5)

	metrics := r.All()
	if len(metrics) != 2 {
		t.Fatalf("expected 2 metrics, got %d", len(metrics))
	}

	for _, m := range metrics {
		if m.Name != "cfw_policy_hits" {
			t.Fatalf("expected name cfw_policy_hits, got %s", m.Name)
		}
		if m.Type != MetricTypeCounter {
			t.Fatalf("expected counter type, got %s", m.Type)
		}
		if m.Labels["policy"] == "p1" && m.Labels["action"] == "accept" {
			if m.Value != 3 {
				t.Fatalf("expected value 3, got %v", m.Value)
			}
		}
		if m.Labels["policy"] == "p1" && m.Labels["action"] == "deny" {
			if m.Value != 5 {
				t.Fatalf("expected value 5, got %v", m.Value)
			}
		}
	}
}

func TestMetricsGauge(t *testing.T) {
	r := NewRegistry()

	r.Gauge("cfw_connections", map[string]string{"zone": "LAN"}, 100)
	r.Gauge("cfw_connections", map[string]string{"zone": "LAN"}, 50)

	metrics := r.All()
	if len(metrics) != 1 {
		t.Fatalf("expected 1 metric, got %d", len(metrics))
	}
	if metrics[0].Value != 50 {
		t.Fatalf("expected gauge value 50, got %v", metrics[0].Value)
	}
	if metrics[0].Type != MetricTypeGauge {
		t.Fatalf("expected gauge type, got %s", metrics[0].Type)
	}
}

func TestMetricsObserve(t *testing.T) {
	r := NewRegistry()

	r.Observe("cfw_latency_ms", map[string]string{"link": "wan1"}, 42.5)
	r.Observe("cfw_latency_ms", map[string]string{"link": "wan1"}, 55.0)

	metrics := r.All()
	if len(metrics) != 1 {
		t.Fatalf("expected 1 metric, got %d", len(metrics))
	}
	if metrics[0].Value != 55.0 {
		t.Fatalf("expected observe value 55.0, got %v", metrics[0].Value)
	}
	if metrics[0].Type != MetricTypeHistogram {
		t.Fatalf("expected histogram type, got %s", metrics[0].Type)
	}
}

func TestMetricsLabels(t *testing.T) {
	r := NewRegistry()

	r.Counter("cfw_packets", map[string]string{"interface": "eth0", "zone": "WAN"}, 10)
	r.Counter("cfw_packets", map[string]string{"interface": "eth1", "zone": "LAN"}, 20)

	metrics := r.All()
	if len(metrics) != 2 {
		t.Fatalf("expected 2 metrics with different labels, got %d", len(metrics))
	}

	for _, m := range metrics {
		if m.Labels["interface"] == "eth0" {
			if m.Value != 10 {
				t.Fatalf("expected value 10 for eth0, got %v", m.Value)
			}
		}
		if m.Labels["interface"] == "eth1" {
			if m.Value != 20 {
				t.Fatalf("expected value 20 for eth1, got %v", m.Value)
			}
		}
	}
}
