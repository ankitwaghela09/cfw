package policy

import (
	"fmt"
	"strconv"
	"strings"
)

// ServiceProtocol is the IP protocol of a service object.
type ServiceProtocol string

const (
	ProtocolTCP ServiceProtocol = "tcp"
	ProtocolUDP ServiceProtocol = "udp"
	ProtocolAny ServiceProtocol = "any"
)

// Service is a named service object or inline port/protocol used in policy matching.
type Service struct {
	Name       string            // empty for inline services
	Protocol   ServiceProtocol
	PortRanges []PortRange       // empty means all ports for the protocol
	Members    []*Service        // populated when this is a group
	Group      bool              // true when this represents a group of services
	Inline     bool              // true when constructed inline, not from a named object
}

// PortRange is an inclusive port range.
type PortRange struct {
	Start uint16
	End   uint16
}

// Contains reports whether proto/port matches this service.
func (s *Service) Contains(proto ServiceProtocol, port uint16) bool {
	if s.Group {
		for _, m := range s.Members {
			if m.Contains(proto, port) {
				return true
			}
		}
		return false
	}
	if s.Protocol != ProtocolAny && s.Protocol != proto {
		return false
	}
	if len(s.PortRanges) == 0 {
		return true // all ports
	}
	for _, pr := range s.PortRanges {
		if port >= pr.Start && port <= pr.End {
			return true
		}
	}
	return false
}

// String renders the service for display/logging.
func (s *Service) String() string {
	if s.Name != "" && !s.Inline {
		return s.Name
	}
	if len(s.PortRanges) == 0 {
		return string(s.Protocol)
	}
	var parts []string
	for _, pr := range s.PortRanges {
		if pr.Start == pr.End {
			parts = append(parts, strconv.Itoa(int(pr.Start)))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", pr.Start, pr.End))
		}
	}
	return string(s.Protocol) + "/" + strings.Join(parts, ",")
}

// TCP builds a named TCP service object with one or more ports/ranges.
func TCP(name string, ports ...uint16) *Service {
	return &Service{Name: name, Protocol: ProtocolTCP, PortRanges: PortsToRanges(ports)}
}

// UDP builds a named UDP service object with one or more ports/ranges.
func UDP(name string, ports ...uint16) *Service {
	return &Service{Name: name, Protocol: ProtocolUDP, PortRanges: PortsToRanges(ports)}
}

// ServiceGroup builds a named service group from member objects.
func ServiceGroup(name string, members ...*Service) *Service {
	return &Service{Name: name, Group: true, Members: members}
}

// InlineTCP builds an inline TCP service from ports.
func InlineTCP(ports ...uint16) *Service {
	return &Service{Protocol: ProtocolTCP, PortRanges: PortsToRanges(ports), Inline: true}
}

// InlineUDP builds an inline UDP service from ports.
func InlineUDP(ports ...uint16) *Service {
	return &Service{Protocol: ProtocolUDP, PortRanges: PortsToRanges(ports), Inline: true}
}

// AnyService matches any protocol and port.
func AnyService() *Service {
	return &Service{Protocol: ProtocolAny}
}

func PortsToRanges(ports []uint16) []PortRange {
	ranges := make([]PortRange, len(ports))
	for i, p := range ports {
		ranges[i] = PortRange{Start: p, End: p}
	}
	return ranges
}
