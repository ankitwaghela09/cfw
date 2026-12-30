# ADR 0070 — Packet Capture (pcap) (v7)

## Status
Accepted

## Context
v7 adds packet capture for troubleshooting. Options: BPF expressions only, or simple interface/protocol filters only.

## Decision
BPF (Berkeley Packet Filter) expressions — industry standard for packet filtering.

## Consequences
- Positive: Industry standard, powerful filtering, widely supported
- Negative: BPF syntax has learning curve
- Trade-off: Chose BPF for industry-standard packet filtering
