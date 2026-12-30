# ADR 0091 — NAT Service (v8)

## Status
Proposed

## Context
v7's `pkg/nftables` renderer can emit SNAT/DNAT/masquerade rules and `pkg/policy` has NATMode, but cfw has no NAT management service: no Virtual IPs (VIPs/port forwarding), no 1:1 NAT, no NAT pools, no central NAT policy rules. FortiGate exposes these as core NAT features.

## Decision
Add `pkg/nat` managing: VirtualIP (ext IP:port → int IP:port), NAT1to1, NATPool, CentralNAT policy rules. Integrates with `pkg/nftables` renderer (dnat/snat/masquerade already supported) and `pkg/policy` NATMode.

## Consequences
- Positive: Full NAT parity with FortiGate; port forwarding, 1:1 NAT, IP pools.
- Negative: More config surface; renderer must honor NAT order (DNAT before SNAT).
- Trade-off: Reuse existing `pkg/policy.NATMode` rather than inventing a new enum.
