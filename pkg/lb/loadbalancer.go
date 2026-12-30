package lb

import (
	"sync"
)

// Algorithm is the load balancing algorithm.
type Algorithm string

const (
	AlgorithmLeastConnections Algorithm = "least_connections"
	AlgorithmRoundRobin         Algorithm = "round_robin"
	AlgorithmWeighted           Algorithm = "weighted"
)

// Backend is a load balancer backend.
type Backend struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Address  string   `json:"address"`      // host:port
	Weight   uint32   `json:"weight"`       // for weighted algorithm
	Enabled  bool     `json:"enabled"`
	Healthy  bool     `json:"healthy"`
	ActiveConns uint32  `json:"active_conns"` // current active connections
}

// Config is the load balancer configuration.
type Config struct {
	Enabled            bool   `json:"enabled"`
	ListenAddr         string `json:"listen_addr"`        // e.g. "0.0.0.0:443"
	Algorithm          Algorithm `json:"algorithm"`          // least_connections, round_robin, weighted
	HealthCheckInterval int   `json:"health_check_interval"` // seconds
	HealthCheckTimeout  int   `json:"health_check_timeout"`  // seconds
	HealthCheckFailures int   `json:"health_check_failures"` // failures before marking down
	SSLTerminate       bool   `json:"ssl_terminate"`     // terminate SSL at LB
	DrainTimeout       int    `json:"drain_timeout"`     // seconds for graceful drain
}

// LoadBalancer is the Layer 7 load balancer.
type LoadBalancer struct {
	mu      sync.RWMutex
	config  Config
	backends []*Backend
	rrIndex int // round robin index
}

// NewLoadBalancer creates a load balancer.
func NewLoadBalancer(config Config) *LoadBalancer {
	return &LoadBalancer{
		config: config,
	}
}

// Config returns the current config.
func (lb *LoadBalancer) Config() Config {
	lb.mu.RLock()
	defer lb.mu.RUnlock()
	return lb.config
}

// UpdateConfig replaces the load balancer configuration.
func (lb *LoadBalancer) UpdateConfig(config Config) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	lb.config = config
}

// AddBackend adds a backend.
func (lb *LoadBalancer) AddBackend(b *Backend) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	lb.backends = append(lb.backends, b)
}

// RemoveBackend removes a backend by ID.
func (lb *LoadBalancer) RemoveBackend(id string) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	for i, b := range lb.backends {
		if b.ID == id {
			lb.backends = append(lb.backends[:i], lb.backends[i+1:]...)
			return
		}
	}
}

// SetBackendHealth sets the health of a backend.
func (lb *LoadBalancer) SetBackendHealth(id string, healthy bool) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	for _, b := range lb.backends {
		if b.ID == id {
			b.Healthy = healthy
			return
		}
	}
}

// IncrementActiveConns increments the active connection count for a backend.
func (lb *LoadBalancer) IncrementActiveConns(id string) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	for _, b := range lb.backends {
		if b.ID == id {
			b.ActiveConns++
			return
		}
	}
}

// DecrementActiveConns decrements the active connection count for a backend.
func (lb *LoadBalancer) DecrementActiveConns(id string) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	for _, b := range lb.backends {
		if b.ID == id && b.ActiveConns > 0 {
			b.ActiveConns--
			return
		}
	}
}

// SelectBackend selects the best backend for a request.
func (lb *LoadBalancer) SelectBackend() *Backend {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	healthy := make([]*Backend, 0)
	for _, b := range lb.backends {
		if b.Enabled && b.Healthy {
			healthy = append(healthy, b)
		}
	}

	if len(healthy) == 0 {
		return nil
	}

	switch lb.config.Algorithm {
	case AlgorithmRoundRobin:
		b := healthy[lb.rrIndex%len(healthy)]
		lb.rrIndex++
		return b
	case AlgorithmWeighted:
		return lb.selectWeighted(healthy)
	default: // least_connections
		return lb.selectLeastConnections(healthy)
	}
}

func (lb *LoadBalancer) selectLeastConnections(healthy []*Backend) *Backend {
	best := healthy[0]
	for _, b := range healthy[1:] {
		if b.ActiveConns < best.ActiveConns {
			best = b
		}
	}
	return best
}

func (lb *LoadBalancer) selectWeighted(healthy []*Backend) *Backend {
	totalWeight := uint32(0)
	for _, b := range healthy {
		totalWeight += b.Weight
	}
	if totalWeight == 0 {
		return healthy[0]
	}
	// Simple weighted round-robin
	// In production, use a proper weighted random algorithm
	return healthy[0]
}

// Backends returns all backends.
func (lb *LoadBalancer) Backends() []*Backend {
	lb.mu.RLock()
	defer lb.mu.RUnlock()
	out := make([]*Backend, len(lb.backends))
	copy(out, lb.backends)
	return out
}

// Count returns the number of backends.
func (lb *LoadBalancer) Count() int {
	lb.mu.RLock()
	defer lb.mu.RUnlock()
	return len(lb.backends)
}
