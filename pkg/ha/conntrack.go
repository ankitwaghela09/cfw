package ha

import (
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// ConntrackEntry is a single connection-tracking entry serializable for HA sync.
type ConntrackEntry struct {
	Tuple     ConntrackTuple   `json:"tuple"`
	Counter   ConntrackCounter `json:"counter"`
	Status    uint32           `json:"status"`
	Timeout   uint32           `json:"timeout"`
	Mark      uint32           `json:"mark,omitempty"`
	Use       uint32           `json:"use,omitempty"`
}

// ConntrackTuple describes the 5-tuple plus protocol and direction.
// IPs are stored as strings for clean JSON serialization.
type ConntrackTuple struct {
	SrcIP   string `json:"src_ip"`
	DstIP   string `json:"dst_ip"`
	SrcPort uint16 `json:"src_port"`
	DstPort uint16 `json:"dst_port"`
	Proto   uint8  `json:"proto"` // 6=TCP, 17=UDP, 1=ICMP
}

// ConntrackCounter tracks bytes/packets for the entry.
type ConntrackCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ConntrackTable is a snapshot of all conntrack entries.
type ConntrackTable struct {
	Entries  []*ConntrackEntry `json:"entries"`
	SyncedAt time.Time         `json:"synced_at"`
}

// Serialize encodes the table to JSON bytes for transport over the sync channel.
func (ct *ConntrackTable) Serialize() ([]byte, error) {
	return json.Marshal(ct)
}

// Deserialize decodes a table from JSON bytes received over the sync channel.
func DeserializeConntrackTable(data []byte) (*ConntrackTable, error) {
	var ct ConntrackTable
	if err := json.Unmarshal(data, &ct); err != nil {
		return nil, fmt.Errorf("json decode conntrack: %w", err)
	}
	return &ct, nil
}

// DumpConntrackFunc is a seam for dumping conntrack, replaceable in tests.
var DumpConntrackFunc = func() (*ConntrackTable, error) {
	return dumpConntrackReal()
}

// RestoreConntrackFunc is a seam for restoring conntrack, replaceable in tests.
var RestoreConntrackFunc = func(ct *ConntrackTable) error {
	return restoreConntrackReal(ct)
}

// DumpConntrack reads the live conntrack table via `nft list conntrack`.
// Returns an empty table (not an error) if conntrack is unsupported.
func DumpConntrack() (*ConntrackTable, error) {
	return DumpConntrackFunc()
}

// RestoreConntrack applies a conntrack table to the local kernel via nft add element.
func RestoreConntrack(ct *ConntrackTable) error {
	return RestoreConntrackFunc(ct)
}

func dumpConntrackReal() (*ConntrackTable, error) {
	cmd := exec.Command("nft", "list", "conntrack")
	out, err := cmd.Output()
	if err != nil {
		// conntrack may not be enabled; return empty table rather than failing HA.
		if strings.Contains(err.Error(), "No such file or directory") ||
			strings.Contains(err.Error(), "Operation not supported") ||
			strings.Contains(err.Error(), "executable file not found") {
			return &ConntrackTable{}, nil
		}
		return nil, fmt.Errorf("nft list conntrack: %w", err)
	}
	return parseConntrackOutput(out), nil
}

func restoreConntrackReal(ct *ConntrackTable) error {
	if len(ct.Entries) == 0 {
		return nil
	}
	var cmds []string
	cmds = append(cmds, "add element inet cfw conntrack {")
	for _, e := range ct.Entries {
		cmds = append(cmds, conntrackElement(e))
	}
	cmds = append(cmds, "}")
	input := strings.Join(cmds, "\n") + "\n"
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(input)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft restore conntrack: %w", err)
	}
	return nil
}

// conntrackElement renders a single conntrack entry as an nftables set element.
func conntrackElement(e *ConntrackEntry) string {
	t := e.Tuple
	var proto string
	switch t.Proto {
	case 6:
		proto = "tcp"
	case 17:
		proto = "udp"
	case 1:
		proto = "icmp"
	default:
		proto = "ip"
	}
	return fmt.Sprintf(
		"    { %s %s %s %d %d %d : %d }\n",
		proto,
		t.SrcIP,
		t.DstIP,
		t.SrcPort,
		t.DstPort,
		e.Status,
		e.Timeout,
	)
}

// parseConntrackOutput parses `nft list conntrack` output into a ConntrackTable.
// This is a best-effort parser; unparseable lines are skipped.
func parseConntrackOutput(out []byte) *ConntrackTable {
	ct := &ConntrackTable{SyncedAt: time.Now()}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "table") ||
			strings.HasPrefix(line, "{") || strings.HasPrefix(line, "}") ||
			strings.HasPrefix(line, "#") {
			continue
		}
		if e := parseConntrackLine(line); e != nil {
			ct.Entries = append(ct.Entries, e)
		}
	}
	return ct
}

// parseConntrackStatus maps a textual conntrack status to a uint32 code.
func parseConntrackStatus(s string) uint32 {
	switch strings.ToLower(s) {
	case "established":
		return 1
	case "syn_sent", "syn_recv":
		return 2
	case "fin_wait", "time_wait", "close", "close_wait", "last_ack", "listen", "closing":
		return 3
	case "udp", "icmp":
		return 4
	default:
		// Try numeric parse
		var n uint32
		fmt.Sscanf(s, "%d", &n)
		return n
	}
}

// parseConntrackLine parses a single conntrack line like:
// "tcp 10.0.0.5 192.168.0.50 12345 80 : established 432100"
func parseConntrackLine(line string) *ConntrackEntry {
	fields := strings.Fields(line)
	if len(fields) < 7 {
		return nil
	}
	proto := fields[0]
	var p uint8
	switch proto {
	case "tcp":
		p = 6
	case "udp":
		p = 17
	case "icmp":
		p = 1
	default:
		return nil
	}
	srcIP := fields[1]
	dstIP := fields[2]
	if net.ParseIP(srcIP) == nil || net.ParseIP(dstIP) == nil {
		return nil
	}
	var srcPort, dstPort uint16
	fmt.Sscanf(fields[3], "%d", &srcPort)
	fmt.Sscanf(fields[4], "%d", &dstPort)

	// fields[5] is ":", fields[6] is status (textual or numeric), fields[7] is timeout
	status := parseConntrackStatus(fields[6])
	var timeout uint32
	if len(fields) > 7 {
		fmt.Sscanf(fields[7], "%d", &timeout)
	}

	return &ConntrackEntry{
		Tuple: ConntrackTuple{
			SrcIP:   srcIP,
			DstIP:   dstIP,
			SrcPort: srcPort,
			DstPort: dstPort,
			Proto:   p,
		},
		Status:  status,
		Timeout: timeout,
	}
}
