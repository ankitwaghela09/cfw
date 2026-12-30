# ADR 0040 — GitOps DR (v6)

## Status
Accepted

## Context
v5 added GitOps config sync and A/B upgrades. v6 extends to multi-region DR.

## Decision
Multi-region active-active with automatic failback. RPO 5 minutes, RTO 30 minutes. GitOps config sync across regions with drift auto-remediation.

## Consequences
- Positive: Zero-downtime regional failover, config consistency across regions.
- Negative: Cross-region latency, conflict resolution complexity.
- Trade-off: Chose active-active over active-passive for zero-downtime failover.
