# ADR 0051 — Per-Tenant SLA (v7)

## Status
Accepted

## Context
v4 added VRF multi-tenancy. v6 added per-tenant SLAs. v7 evolves this further.

## Decision
Yes — per-tenant SLAs with QoS guarantees and usage metering. All four metrics (uptime, throughput, packet loss, latency) with per-tenant thresholds.

## Consequences
- Positive: Multi-tenant billing, SLA guarantees, resource isolation
- Negative: Complex metering and billing logic, per-tenant resource overhead
- Trade-off: Chose both bytes and connection-hours for comprehensive metering
