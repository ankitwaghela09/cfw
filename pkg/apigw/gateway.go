package apigw

import (
	"sync"
)

// RouteAction is the action to take for a matched API route.
type RouteAction string

const (
	ActionProxy   RouteAction = "proxy"
	ActionRewrite RouteAction = "rewrite"
	ActionRedirect RouteAction = "redirect"
	ActionDeny    RouteAction = "deny"
)

// Route is an API gateway route definition.
type Route struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Path        string   `json:"path"`          // path pattern (supports wildcards)
	Methods     []string `json:"methods"`       // HTTP methods
	Backend     string   `json:"backend"`       // upstream backend URL
	Action      RouteAction `json:"action"`
	AuthRequired bool    `json:"auth_required"`
	RateLimit   int      `json:"rate_limit"`    // requests per second
	Enabled     bool     `json:"enabled"`
}

// Match checks if the route matches the given path and method.
func (r *Route) Match(path, method string) bool {
	if !r.Enabled {
		return false
	}
	if len(r.Methods) > 0 {
		found := false
		for _, m := range r.Methods {
			if m == method {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return pathMatch(r.Path, path)
}

func pathMatch(pattern, path string) bool {
	if pattern == path {
		return true
	}
	if len(pattern) > 0 && pattern[len(pattern)-1] == '*' {
		prefix := pattern[:len(pattern)-1]
		return len(path) >= len(prefix) && path[:len(prefix)] == prefix
	}
	return false
}

// Config is the API Gateway configuration.
type Config struct {
	Enabled    bool   `json:"enabled"`
	ListenAddr string `json:"listen_addr"`    // e.g. "0.0.0.0:8080"
	RateLimit  int    `json:"rate_limit"`    // default requests per second
	CacheTTL   int    `json:"cache_ttl"`     // response cache TTL in seconds
}

// Gateway is the API gateway engine.
type Gateway struct {
	mu     sync.RWMutex
	config Config
	routes []*Route
}

// NewGateway creates an API gateway.
func NewGateway(config Config) *Gateway {
	return &Gateway{
		config: config,
	}
}

// Config returns the current config.
func (g *Gateway) Config() Config {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.config
}

// UpdateConfig replaces the gateway configuration.
func (g *Gateway) UpdateConfig(config Config) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.config = config
}

// AddRoute adds a route.
func (g *Gateway) AddRoute(route *Route) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.routes = append(g.routes, route)
}

// RemoveRoute removes a route by ID.
func (g *Gateway) RemoveRoute(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, r := range g.routes {
		if r.ID == id {
			g.routes = append(g.routes[:i], g.routes[i+1:]...)
			return
		}
	}
}

// EnableRoute toggles a route.
func (g *Gateway) EnableRoute(id string, enabled bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range g.routes {
		if r.ID == id {
			r.Enabled = enabled
			return
		}
	}
}

// Match finds the best matching route for a request.
func (g *Gateway) Match(path, method string) *Route {
	g.mu.RLock()
	defer g.mu.RUnlock()

	for _, r := range g.routes {
		if r.Match(path, method) {
			return r
		}
	}
	return nil
}

// Routes returns all configured routes.
func (g *Gateway) Routes() []*Route {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]*Route, len(g.routes))
	copy(out, g.routes)
	return out
}

// Count returns the number of routes.
func (g *Gateway) Count() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.routes)
}
