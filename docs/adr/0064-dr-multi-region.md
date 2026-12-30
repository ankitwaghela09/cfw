# ADR 0064 — Disaster Recovery Multi-Region (v7)

## Status
Accepted

## Context
v5 added active-active HA. v6 added multi-region active-active. v7 evolves this further.

## Decision
Yes — multi-region active-active with automated failback.

## Consequences
- Positive: Zero-downtime failover across regions, config consistency across regions
- Negative: Higher infrastructure cost, complexity of sync conflict resolution
- Trade-off: Chose active-active over active-passive for zero-downtime failover
