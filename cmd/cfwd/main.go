// Package main is the cfw daemon: REST API, nftables renderer, HA peer sync.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:8443", "HTTP listen address")
	config := flag.String("config", "", "path to JSON config file (optional)")
	zones := flag.String("zones", "", `zone-to-interface map, e.g. 'LAN:eth0,WAN:eth1'`)
	apply := flag.Bool("apply", false, "actually apply nftables rules (default: dry-run)")
	flag.Parse()

	if err := run(*listen, *config, *zones, *apply); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(listen, configPath, zonesStr string, apply bool) error {
	zoneIF, err := parseZones(zonesStr)
	if err != nil {
		return fmt.Errorf("parse zones: %w", err)
	}

	s, err := NewServer(listen, configPath, zoneIF, apply)
	if err != nil {
		return fmt.Errorf("new server: %w", err)
	}

	log.Printf("cfwd listening on %s (apply=%v)", listen, apply)
	return s.ListenAndServe()
}

// parseZones parses a comma-separated "zone:iface,zone:iface" string.
func parseZones(s string) (map[string][]string, error) {
	m := map[string][]string{}
	if s == "" {
		return m, nil
	}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid zone mapping: %q (expected zone:iface)", pair)
		}
		zone := strings.TrimSpace(parts[0])
		iface := strings.TrimSpace(parts[1])
		m[zone] = append(m[zone], iface)
	}
	return m, nil
}
