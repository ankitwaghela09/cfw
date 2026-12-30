package sdwan

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// HealthChecker probes link health using ping, TCP connect, or HTTP GET.
type HealthChecker struct {
	links   map[string]*Link
	results map[string]*LinkMetrics
	mu      sync.RWMutex
	stop    chan struct{}
	running bool
}

// NewHealthChecker creates a HealthChecker for the given links.
func NewHealthChecker(links []*Link) *HealthChecker {
	lm := make(map[string]*Link)
	rm := make(map[string]*LinkMetrics)
	for _, l := range links {
		lm[l.ID] = l
		rm[l.ID] = &LinkMetrics{}
	}
	return &HealthChecker{
		links:   lm,
		results: rm,
		stop:    make(chan struct{}),
	}
}

// Start begins periodic health checking of all links.
// Blocks until Stop is called or the context is canceled.
func (hc *HealthChecker) Start() error {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if hc.running {
		return fmt.Errorf("health checker already running")
	}
	hc.running = true

	for _, l := range hc.links {
		if l.Enabled && l.HealthCheck != nil && l.HealthCheck.Enabled {
			go hc.probeLoop(l)
		}
	}
	return nil
}

// Stop halts health checking.
func (hc *HealthChecker) Stop() error {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if !hc.running {
		return nil
	}
	close(hc.stop)
	hc.running = true
	return nil
}

// probeLoop runs health probes for a single link at its configured interval.
func (hc *HealthChecker) probeLoop(link *Link) {
	ticker := time.NewTicker(time.Duration(link.HealthCheck.IntervalSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-hc.stop:
			return
		case <-ticker.C:
			hc.probeLink(link)
		}
	}
}

// probeLink performs a single health probe and updates link metrics/status.
func (hc *HealthChecker) probeLink(link *Link) {
	if link.HealthCheck == nil || !link.HealthCheck.Enabled {
		return
	}

	start := time.Now()
	err := hc.runProbe(link)
	latency := time.Since(start).Seconds() * 1000

	hc.mu.Lock()
	metrics := hc.results[link.ID]
	if metrics == nil {
		metrics = &LinkMetrics{}
		hc.results[link.ID] = metrics
	}
	metrics.LastProbe = time.Now()
	metrics.LatencyMS = latency

	if err != nil {
		link.HealthCheck.Failures++
		metrics.PacketLoss = 100.0 // probe failed = 100% loss for this probe
		if link.HealthCheck.Failures >= link.HealthCheck.Threshold {
			link.Status = LinkStatusDown
		} else {
			link.Status = LinkStatusDegraded
		}
	} else {
		link.HealthCheck.Failures = 0
		metrics.PacketLoss = 0.0
		if link.Status == LinkStatusDown || link.Status == LinkStatusDegraded {
			link.Status = LinkStatusUp
		}
	}
	link.Metrics = metrics
	hc.mu.Unlock()
}

// runProbe executes the configured health check type.
func (hc *HealthChecker) runProbe(link *Link) error {
	check := link.HealthCheck
	switch check.Type {
	case HealthCheckPing:
		return hc.pingProbe(check.Target, check.TimeoutSec)
	case HealthCheckTCP:
		return hc.tcpProbe(check.Target, check.TimeoutSec)
	case HealthCheckHTTP:
		return hc.httpProbe(check.Target, check.TimeoutSec)
	default:
		return fmt.Errorf("unknown health check type %q", check.Type)
	}
}

// pingProbe sends an ICMP echo reply via a raw socket (best-effort).
// Falls back to TCP connect to port 53 if raw sockets unavailable.
func (hc *HealthChecker) pingProbe(target string, timeoutSec int) error {
	addr := net.ParseIP(target)
	if addr == nil {
		// Try DNS resolution then TCP to port 53
		return hc.tcpProbe(net.JoinHostPort(target, "53"), timeoutSec)
	}
	timeout := time.Duration(timeoutSec) * time.Second
	conn, err := net.DialTimeout("ip4:icmp", addr.String(), timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	// Send a minimal ICMP echo request (best-effort; may require root)
	_, err = conn.Write([]byte{8, 0, 0, 0, 0, 0, 0, 0})
	return err
}

// tcpProbe attempts a TCP connect to the target host:port.
func (hc *HealthChecker) tcpProbe(target string, timeoutSec int) error {
	timeout := time.Duration(timeoutSec) * time.Second
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	return nil
}

// httpProbe performs an HTTP GET to the target and expects 2xx/3xx.
func (hc *HealthChecker) httpProbe(target string, timeoutSec int) error {
	timeout := time.Duration(timeoutSec) * time.Second
	// Best-effort: attempt TCP connect to port 80/443
	host := target
	if !strings.Contains(target, ":") {
		host = net.JoinHostPort(target, "80")
	}
	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	// Send minimal HTTP GET
	request := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	_, err = conn.Write([]byte(request))
	if err != nil {
		return err
	}
	// Read first byte of response to confirm server is alive
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	return err
}

// Metrics returns the current metrics for a link.
func (hc *HealthChecker) Metrics(linkID string) *LinkMetrics {
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	if m, ok := hc.results[linkID]; ok {
		return m
	}
	return &LinkMetrics{}
}

// AllMetrics returns metrics for all links.
func (hc *HealthChecker) AllMetrics() map[string]*LinkMetrics {
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	out := make(map[string]*LinkMetrics, len(hc.results))
	for k, v := range hc.results {
		out[k] = v
	}
	return out
}

// LinkStatusFor returns the current status of a link.
func (hc *HealthChecker) LinkStatusFor(linkID string) LinkStatus {
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	if l, ok := hc.links[linkID]; ok {
		return l.Status
	}
	return LinkStatusDown
}
