# ADR 0094 — DoS / DDoS Flood Protection (v8)

## Status
Proposed

## Context
`pkg/ips` detects exploit signatures but not volumetric floods (SYN/UDP/ICMP). FortiGate has DoS policies with anomaly detection and flood thresholds.

## Decision
Add `pkg/dos`: anomaly detection (malformed packets, invalid TCP flags), flood thresholds (SYN/UDP/ICMP pps/bps), per-IP rate limiting with block/allow and block duration. Applied as a security profile in `pkg/policy`.

## Consequences
- Positive: Flood and anomaly mitigation; per-policy DoS profiles.
- Negative: Requires packet-rate inspection in data plane (nftables/XDP hook).
- Trade-off: Threshold-based (not behavioral ML) for v8; anomaly ML deferred.
