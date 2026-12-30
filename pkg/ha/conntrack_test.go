package ha

import (
	"testing"
	"time"
)

func TestConntrackEntrySerializeRoundTrip(t *testing.T) {
	ct := &ConntrackTable{
		SyncedAt: time.Now(),
		Entries: []*ConntrackEntry{
			{
				Tuple: ConntrackTuple{
					SrcIP:   "10.0.0.5",
					DstIP:   "192.168.0.50",
					SrcPort: 12345,
					DstPort: 80,
					Proto:   6, // TCP
				},
				Counter: ConntrackCounter{Packets: 100, Bytes: 5000},
				Status:  1, // established
				Timeout: 43200,
			},
			{
				Tuple: ConntrackTuple{
					SrcIP:   "10.0.0.6",
					DstIP:   "192.168.0.51",
					SrcPort: 50000,
					DstPort: 53,
					Proto:   17, // UDP
				},
				Counter: ConntrackCounter{Packets: 5, Bytes: 250},
				Status:  2,
				Timeout: 30,
			},
		},
	}

	data, err := ct.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	back, err := DeserializeConntrackTable(data)
	if err != nil {
		t.Fatalf("deserialize: %v", err)
	}
	if len(back.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(back.Entries))
	}
	if back.Entries[0].Tuple.SrcIP != "10.0.0.5" {
		t.Fatalf("expected src IP 10.0.0.5, got %s", back.Entries[0].Tuple.SrcIP)
	}
	if back.Entries[0].Tuple.DstPort != 80 {
		t.Fatalf("expected dst port 80, got %d", back.Entries[0].Tuple.DstPort)
	}
	if back.Entries[1].Tuple.Proto != 17 {
		t.Fatalf("expected proto UDP(17), got %d", back.Entries[1].Tuple.Proto)
	}
	if back.Entries[1].Status != 2 {
		t.Fatalf("expected status 2, got %d", back.Entries[1].Status)
	}
}

func TestConntrackTableEmptySerialize(t *testing.T) {
	ct := &ConntrackTable{Entries: []*ConntrackEntry{}}
	data, err := ct.Serialize()
	if err != nil {
		t.Fatalf("serialize empty: %v", err)
	}
	back, err := DeserializeConntrackTable(data)
	if err != nil {
		t.Fatalf("deserialize empty: %v", err)
	}
	if len(back.Entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(back.Entries))
	}
}

func TestParseConntrackLine(t *testing.T) {
	// TCP established with textual status
	e := parseConntrackLine("tcp 10.0.0.5 192.168.0.50 12345 80 : established 43200")
	if e == nil {
		t.Fatal("expected parsed entry")
	}
	if e.Tuple.Proto != 6 {
		t.Fatalf("expected TCP(6), got %d", e.Tuple.Proto)
	}
	if e.Tuple.SrcIP != "10.0.0.5" {
		t.Fatalf("expected src IP 10.0.0.5, got %s", e.Tuple.SrcIP)
	}
	if e.Tuple.DstIP != "192.168.0.50" {
		t.Fatalf("expected dst IP 192.168.0.50, got %s", e.Tuple.DstIP)
	}
	if e.Tuple.SrcPort != 12345 {
		t.Fatalf("expected src port 12345, got %d", e.Tuple.SrcPort)
	}
	if e.Tuple.DstPort != 80 {
		t.Fatalf("expected dst port 80, got %d", e.Tuple.DstPort)
	}
	if e.Status != 1 {
		t.Fatalf("expected status 1 (established), got %d", e.Status)
	}
	if e.Timeout != 43200 {
		t.Fatalf("expected timeout 43200, got %d", e.Timeout)
	}

	// UDP with numeric status
	e = parseConntrackLine("udp 10.0.0.6 192.168.0.51 50000 53 : 4 30")
	if e == nil {
		t.Fatal("expected parsed UDP entry")
	}
	if e.Tuple.Proto != 17 {
		t.Fatalf("expected UDP(17), got %d", e.Tuple.Proto)
	}
	if e.Status != 4 {
		t.Fatalf("expected status 4, got %d", e.Status)
	}

	// Numeric status
	e = parseConntrackLine("tcp 10.0.0.5 192.168.0.50 12345 80 : 5 100")
	if e == nil {
		t.Fatal("expected parsed entry with numeric status")
	}
	if e.Status != 5 {
		t.Fatalf("expected status 5, got %d", e.Status)
	}

	// Invalid lines
	if parseConntrackLine("") != nil {
		t.Fatal("expected nil for empty line")
	}
	if parseConntrackLine("table inet cfw {") != nil {
		t.Fatal("expected nil for table line")
	}
	if parseConntrackLine("tcp badip 192.168.0.50 12345 80") != nil {
		t.Fatal("expected nil for invalid IP")
	}
}

func TestParseConntrackOutput(t *testing.T) {
	out := []byte(`table inet cfw {
	chain conntrack {
		tcp 10.0.0.5 192.168.0.50 12345 80 : established 43200
		udp 10.0.0.6 192.168.0.51 50000 53 : 4 30
	}
}`)
	ct := parseConntrackOutput(out)
	if len(ct.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(ct.Entries))
	}
	if ct.Entries[0].Tuple.Proto != 6 || ct.Entries[1].Tuple.Proto != 17 {
		t.Fatalf("expected TCP then UDP, got %d,%d", ct.Entries[0].Tuple.Proto, ct.Entries[1].Tuple.Proto)
	}
	if ct.Entries[0].Tuple.SrcIP != "10.0.0.5" {
		t.Fatalf("expected src IP 10.0.0.5, got %s", ct.Entries[0].Tuple.SrcIP)
	}
}

func TestConntrackElement(t *testing.T) {
	e := &ConntrackEntry{
		Tuple: ConntrackTuple{
			SrcIP:   "10.0.0.5",
			DstIP:   "192.168.0.50",
			SrcPort: 12345,
			DstPort: 80,
			Proto:   6,
		},
		Status:  1,
		Timeout: 43200,
	}
	line := conntrackElement(e)
	if !stringsContains(line, "tcp") {
		t.Fatalf("expected tcp in element, got %s", line)
	}
	if !stringsContains(line, "10.0.0.5") || !stringsContains(line, "192.168.0.50") {
		t.Fatalf("expected IPs in element, got %s", line)
	}
	if !stringsContains(line, "12345") || !stringsContains(line, "80") {
		t.Fatalf("expected ports in element, got %s", line)
	}
}

func TestParseConntrackStatus(t *testing.T) {
	if parseConntrackStatus("established") != 1 {
		t.Fatal("expected established -> 1")
	}
	if parseConntrackStatus("syn_sent") != 2 {
		t.Fatal("expected syn_sent -> 2")
	}
	if parseConntrackStatus("udp") != 4 {
		t.Fatal("expected udp -> 4")
	}
	if parseConntrackStatus("7") != 7 {
		t.Fatal("expected numeric 7 -> 7")
	}
	if parseConntrackStatus("unknown_status") != 0 {
		t.Fatal("expected unknown -> 0")
	}
}
