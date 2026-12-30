package router

import (
	"fmt"
	"net"
	"sort"
	"sync"

	"cfw/pkg/router/bgp"
	"cfw/pkg/router/ospf"
)

// RouteType is the source of a route.
type RouteType string

const (
	RouteTypeStatic  RouteType = "static"
	RouteTypeConnected RouteType = "connected"
	RouteTypeBGP     RouteType = "bgp"
	RouteTypeOSPF    RouteType = "ospf"
)

// Route is a routing table entry.
type Route struct {
	Destination string    `json:"destination"` // CIDR
	Gateway     string    `json:"gateway"`     // next-hop IP
	Interface   string    `json:"interface"`   // outgoing interface
	Type        RouteType `json:"type"`        // static, connected, bgp, ospf
	Metric      uint32    `json:"metric"`      // route preference (lower wins)
	AdminDist   uint32    `json:"admin_dist"`  // administrative distance
	Tag         uint32    `json:"tag"`         // route tag for redistribution
}

// RouteTable is the global routing table.
type RouteTable struct {
	mu    sync.RWMutex
	routes map[string][]*Route // key = destination CIDR
}

// NewRouteTable creates an empty routing table.
func NewRouteTable() *RouteTable {
	return &RouteTable{routes: make(map[string][]*Route)}
}

// Add adds or updates a route.
func (rt *RouteTable) Add(route *Route) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	key := route.Destination
	rt.routes[key] = append(rt.routes[key], route)
}

// Remove deletes all routes matching destination.
func (rt *RouteTable) Remove(destination string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.routes, destination)
}

// Lookup returns the best route for a destination IP.
// Longest prefix match wins; ties broken by admin distance, then metric.
func (rt *RouteTable) Lookup(ip net.IP) *Route {
	rt.mu.RLock()
	defer rt.mu.RUnlock()

	var best *Route
	var bestPrefixLen int

	for dest, routes := range rt.routes {
		_, ipnet, err := net.ParseCIDR(dest)
		if err != nil {
			continue
		}
		if !ipnet.Contains(ip) {
			continue
		}
		ones, _ := ipnet.Mask.Size()
		if ones < bestPrefixLen {
			continue
		}
		if ones == bestPrefixLen && best != nil {
			// Tie-break: lower admin distance, then lower metric
			for _, r := range routes {
				if r.AdminDist < best.AdminDist || (r.AdminDist == best.AdminDist && r.Metric < best.Metric) {
					best = r
				}
			}
			continue
		}
		// New longest prefix - pick best among routes for this prefix
		bestPrefixLen = ones
		best = routes[0]
		for _, r := range routes[1:] {
			if r.AdminDist < best.AdminDist || (r.AdminDist == best.AdminDist && r.Metric < best.Metric) {
				best = r
			}
		}
	}
	return best
}

// All returns all routes (for config sync / export).
func (rt *RouteTable) All() []*Route {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	var all []*Route
	for _, routes := range rt.routes {
		all = append(all, routes...)
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].Destination < all[j].Destination
	})
	return all
}

// String renders a route for display/CLI.
func (r *Route) String() string {
	return fmt.Sprintf("%s via %s dev %s proto %s metric %d",
		r.Destination, r.Gateway, r.Interface, r.Type, r.Metric)
}

// BGPConfig is BGP configuration.
type BGPConfig struct {
	ASN           uint32   `json:"asn"`
	RouterID      string   `json:"router_id"`
	Neighbors     []BGPPeer `json:"neighbors"`
	Networks      []string  `json:"networks"`       // networks to originate
	Redistribute  []string  `json:"redistribute"`   // protocols to redistribute into BGP
	Communities   []string  `json:"communities"`    // community lists
	Enabled       bool      `json:"enabled"`
}

// BGPPeer is a BGP neighbor.
type BGPPeer struct {
	PeerASN    uint32  `json:"peer_asn"`
	PeerIP     string  `json:"peer_ip"`
	Multihop   bool    `json:"multihop"`
	BFD        bool    `json:"bfd"`
	Description string `json:"description,omitempty"`
}

// OSPFConfig is OSPF configuration.
type OSPFConfig struct {
	RouterID   string   `json:"router_id"`
	Areas      []OSPFArea `json:"areas"`
	Interfaces []OSPFInterface `json:"interfaces"`
	Redistribute []string `json:"redistribute"`
	AuthMD5    string   `json:"auth_md5,omitempty"`
	Enabled    bool     `json:"enabled"`
}

// OSPFArea is an OSPF area.
type OSPFArea struct {
	AreaID string `json:"area_id"`
}

// OSPFInterface is an OSPF-enabled interface.
type OSPFInterface struct {
	Interface string `json:"interface"`
	AreaID    string `json:"area_id"`
	Cost      uint16 `json:"cost"`
}

// Router is the main routing manager.
type Router struct {
	rt       *RouteTable
	bgpCfg   *bgp.BGPConfig
	ospfCfg  *ospf.OSPFConfig
	bgp      *bgp.SessionManager
	ospf     *ospf.Manager
	mu       sync.RWMutex
}

// Compile-time check that Router implements bgp.RouteWriter.
var _ bgp.RouteWriter = (*Router)(nil)

// NewRouter creates a routing manager.
func NewRouter() *Router {
	return &Router{
		rt: NewRouteTable(),
	}
}

// RouteTable returns the underlying route table.
func (r *Router) RouteTable() *RouteTable {
	return r.rt
}

// ConfigureBGP sets BGP configuration.
func (r *Router) ConfigureBGP(cfg *bgp.BGPConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bgpCfg = cfg
	if r.bgp == nil && cfg.Enabled {
		r.bgp = bgp.NewSessionManager(cfg, r)
		return r.bgp.Start()
	}
	if r.bgp != nil && !cfg.Enabled {
		return r.bgp.Stop()
	}
	if r.bgp != nil && cfg.Enabled {
		return r.bgp.Reconfigure(cfg)
	}
	return nil
}

// ConfigureOSPF sets OSPF configuration.
func (r *Router) ConfigureOSPF(cfg *ospf.OSPFConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ospfCfg = cfg
	if r.ospf == nil && cfg.Enabled {
		r.ospf = ospf.NewManager(cfg, r)
		return r.ospf.Start()
	}
	if r.ospf != nil && !cfg.Enabled {
		return r.ospf.Stop()
	}
	if r.ospf != nil && cfg.Enabled {
		return r.ospf.Reconfigure(cfg)
	}
	return nil
}

// AddStaticRoute adds a static route.
func (r *Router) AddStaticRoute(dest, gateway, iface string, metric uint32) error {
	r.rt.Add(&Route{
		Destination: dest,
		Gateway:     gateway,
		Interface:   iface,
		Type:        RouteTypeStatic,
		Metric:      metric,
		AdminDist:   1,
	})
	return nil
}

// RemoveStaticRoute removes a static route.
func (r *Router) RemoveStaticRoute(dest string) {
	r.rt.Remove(dest)
}

// AddRoute implements bgp.RouteWriter - adds a route from BGP.
func (r *Router) AddRoute(dest, gateway, iface string, metric, adminDist uint32) {
	r.rt.Add(&Route{
		Destination: dest,
		Gateway:     gateway,
		Interface:   iface,
		Type:        RouteTypeBGP,
		Metric:      metric,
		AdminDist:   adminDist,
	})
}

// RemoveRoute implements bgp.RouteWriter - removes a BGP route.
func (r *Router) RemoveRoute(dest string) {
	r.rt.Remove(dest)
}

// Status returns routing status.
func (r *Router) Status() map[string]interface{} {
	r.mu.RLock()
	defer r.mu.RUnlock()

	status := map[string]interface{}{
		"routes": len(r.rt.All()),
	}
	if r.bgpCfg != nil {
		status["bgp"] = map[string]interface{}{
			"enabled":    r.bgpCfg.Enabled,
			"asn":        r.bgpCfg.ASN,
			"neighbors":  len(r.bgpCfg.Neighbors),
		}
	}
	if r.ospfCfg != nil {
		status["ospf"] = map[string]interface{}{
			"enabled":   r.ospfCfg.Enabled,
			"areas":     len(r.ospfCfg.Areas),
			"interfaces": len(r.ospfCfg.Interfaces),
		}
	}
	return status
}
