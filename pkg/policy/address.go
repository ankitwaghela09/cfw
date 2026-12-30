package policy

import (
	"fmt"
	"net"
	"strings"
)

// AddressType is the kind of an address object.
type AddressType string

const (
	AddressHost   AddressType = "host"   // single IP
	AddressSubnet AddressType = "subnet" // CIDR
	AddressRange  AddressType = "range"  // IP start-end
	AddressGroup  AddressType = "group"  // named group of objects
)

// Address is a named address object or inline CIDR used in policy matching.
type Address struct {
	Name     string       // empty for inline addresses
	Type     AddressType
	Value    string       // IP, CIDR, or "start-end" for ranges
	Members  []*Address   // populated when Type == AddressGroup
	Inline   bool         // true when constructed inline, not from a named object
}

// ParseCIDR returns the network contained in Value if it is a subnet/host.
func (a *Address) ParseCIDR() (*net.IPNet, error) {
	_, ipnet, err := net.ParseCIDR(a.Value)
	if err != nil {
		// Treat a bare IP as a /32 or /128 host.
		ip := net.ParseIP(a.Value)
		if ip == nil {
			return nil, fmt.Errorf("invalid address value %q", a.Value)
		}
		if ip4 := ip.To4(); ip4 != nil {
			_, ipnet, err = net.ParseCIDR(ip4.String() + "/32")
		} else {
			_, ipnet, err = net.ParseCIDR(ip.String() + "/128")
		}
		if err != nil {
			return nil, err
		}
	}
	return ipnet, nil
}

// Contains reports whether ip is within this address object.
func (a *Address) Contains(ip net.IP) bool {
	switch a.Type {
	case AddressGroup:
		for _, m := range a.Members {
			if m.Contains(ip) {
				return true
			}
		}
		return false
	default:
		ipnet, err := a.ParseCIDR()
		if err != nil {
			return false
		}
		return ipnet.Contains(ip)
	}
}

// String renders the address for display/logging.
func (a *Address) String() string {
	if a.Name != "" && !a.Inline {
		return a.Name
	}
	return a.Value
}

// Host builds a named host address object.
func Host(name, ip string) *Address {
	return &Address{Name: name, Type: AddressHost, Value: ip}
}

// Subnet builds a named subnet address object.
func Subnet(name, cidr string) *Address {
	return &Address{Name: name, Type: AddressSubnet, Value: cidr}
}

// Group builds a named address group from member objects.
func Group(name string, members ...*Address) *Address {
	return &Address{Name: name, Type: AddressGroup, Members: members}
}

// InlineCIDR builds an inline (unnamed) address from a CIDR string.
func InlineCIDR(cidr string) *Address {
	return &Address{Type: AddressSubnet, Value: cidr, Inline: true}
}

// ParseCIDRList parses comma-separated CIDRs into inline addresses.
func ParseCIDRList(s string) []*Address {
	var out []*Address
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, InlineCIDR(part))
	}
	return out
}
