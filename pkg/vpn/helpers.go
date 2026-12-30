package vpn

import (
	"fmt"
	"strings"
)

// parseCIDR parses a CIDR string and returns the IP and network.
func parseCIDR(cidr string) (string, string, error) {
	parts := strings.SplitN(cidr, "/", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid CIDR: %s", cidr)
	}
	return parts[0], parts[1], nil
}
