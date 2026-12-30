package policy

import "net"

// Action is the verdict a policy returns on a match.
type Action string

const (
	ActionAccept Action = "accept"
	ActionDeny   Action = "deny"
)

// NATMode controls how NAT is applied to a matched policy.
type NATMode string

const (
	NATNone     NATMode = "none"     // no NAT
	NATSNAT     NATMode = "snat"     // source NAT only
	NATDNAT     NATMode = "dnat"     // destination NAT only
	NATSNATDNAT NATMode = "snat_dnat" // both source and destination NAT
)

// Policy is a single firewall rule. Policies are evaluated first-match, top-down.
type Policy struct {
	ID       string    // unique rule identifier
	Name     string    // human-readable rule name
	SrcZone  string    // source zone (empty = any)
	DstZone  string    // destination zone (empty = any)
	SrcAddr  []*Address // source address objects / inline CIDRs
	DstAddr  []*Address // destination address objects / inline CIDRs
	Service  []*Service // service objects / inline ports
	Action   Action    // accept or deny
	Log      bool      // log matched traffic
	Enabled  bool      // rule is active
	Schedule string    // time window (empty = always)
	NATMode  NATMode   // NAT mode for matched traffic
}

// Match returns true if the policy matches src/dst zones, addresses, and service.
func (p *Policy) Match(srcZone, dstZone string, srcIP, dstIP net.IP, proto ServiceProtocol, port uint16) bool {
	if !p.Enabled {
		return false
	}
	if p.SrcZone != "" && p.SrcZone != srcZone {
		return false
	}
	if p.DstZone != "" && p.DstZone != dstZone {
		return false
	}
	if !addressListMatches(p.SrcAddr, srcIP) {
		return false
	}
	if !addressListMatches(p.DstAddr, dstIP) {
		return false
	}
	if !serviceListMatches(p.Service, proto, port) {
		return false
	}
	return true
}

// addressListMatches returns true if ip matches any address in the list.
// An empty list matches any address.
func addressListMatches(list []*Address, ip net.IP) bool {
	if len(list) == 0 {
		return true
	}
	for _, a := range list {
		if a.Contains(ip) {
			return true
		}
	}
	return false
}

// serviceListMatches returns true if proto/port matches any service in the list.
// An empty list matches any service.
func serviceListMatches(list []*Service, proto ServiceProtocol, port uint16) bool {
	if len(list) == 0 {
		return true
	}
	for _, s := range list {
		if s.Contains(proto, port) {
			return true
		}
	}
	return false
}

// PolicyList is an ordered list of policies evaluated first-match.
type PolicyList []*Policy

// Eval finds the first matching policy, or returns nil if none match (implicit deny).
func (pl PolicyList) Eval(srcZone, dstZone string, srcIP, dstIP net.IP, proto ServiceProtocol, port uint16) *Policy {
	for _, p := range pl {
		if p.Match(srcZone, dstZone, srcIP, dstIP, proto, port) {
			return p
		}
	}
	return nil
}
