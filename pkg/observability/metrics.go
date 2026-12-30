package observability

import (
	"sort"
	"sync"
	"time"
)

// MetricType is the type of a metric.
type MetricType string

const (
	MetricTypeCounter MetricType = "counter"
	MetricTypeGauge   MetricType = "gauge"
	MetricTypeHistogram MetricType = "histogram"
)

// Metric is a single metric observation.
type Metric struct {
	Name      string            `json:"name"`
	Type      MetricType        `json:"type"`
	Help      string            `json:"help"`
	Value     float64           `json:"value"`
	Labels    map[string]string `json:"labels"`
	Timestamp int64             `json:"timestamp"` // unix milliseconds
}

// Registry is the metrics registry.
type Registry struct {
	mu     sync.RWMutex
	metrics map[string]*Metric
}

// NewRegistry creates a metrics registry.
func NewRegistry() *Registry {
	return &Registry{
		metrics: make(map[string]*Metric),
	}
}

// Counter increments a counter metric by value.
func (r *Registry) Counter(name string, labels map[string]string, value float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := metricKey(name, labels)
	m, ok := r.metrics[key]
	if !ok {
		m = &Metric{
			Name:  name,
			Type:  MetricTypeCounter,
			Help:  "",
			Labels: labels,
		}
		r.metrics[key] = m
	}
	m.Value += value
	m.Timestamp = nowMillis()
}

// Gauge sets a gauge metric to value.
func (r *Registry) Gauge(name string, labels map[string]string, value float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := metricKey(name, labels)
	m, ok := r.metrics[key]
	if !ok {
		m = &Metric{
			Name:  name,
			Type:  MetricTypeGauge,
			Help:  "",
			Labels: labels,
		}
		r.metrics[key] = m
	}
	m.Value = value
	m.Timestamp = nowMillis()
}

// Observe observes a histogram value.
func (r *Registry) Observe(name string, labels map[string]string, value float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := metricKey(name, labels)
	m, ok := r.metrics[key]
	if !ok {
		m = &Metric{
			Name:  name,
			Type:  MetricTypeHistogram,
			Help:  "",
			Labels: labels,
		}
		r.metrics[key] = m
	}
	m.Value = value
	m.Timestamp = nowMillis()
}

// All returns all metrics (for exposition).
func (r *Registry) All() []*Metric {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Metric, 0, len(r.metrics))
	for _, m := range r.metrics {
		cp := *m
		cp.Labels = copyLabels(m.Labels)
		out = append(out, &cp)
	}
	return out
}

// metricKey builds a unique key from name + labels.
// Label keys are sorted to ensure deterministic key generation.
func metricKey(name string, labels map[string]string) string {
	key := name
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		key += "|" + k + "=" + labels[k]
	}
	return key
}

func copyLabels(labels map[string]string) map[string]string {
	if labels == nil {
		return nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[k] = v
	}
	return out
}

func nowMillis() int64 {
	return time.Now().UnixMilli()
}

var _ = sync.Mutex{}
