# ADR 0032 — Disaster Recovery (v5)

## Status
Accepted

## Context
v5 adds geographic HA and automated failover. Options: active-passive, active-active, or active-passive with warm standby.

## Decision
Active-active across sites. RPO 5 minutes, RTO 30 minutes. Both async + sync replication. Config sync via REST API + git sync.

## Consequences
- Positive: Zero or minimal downtime during site failure, config consistency across sites.
- Negative: Higher infrastructure cost (two active sites), complexity of sync conflict resolution.
- Trade-off: Chose active-active over active-passive for zero-downtime failover at acceptable cost.
