# ADR 0039 — Per-Tenant SLA (v6)

## Status
Accepted

## Context
v4 added VRF multi-tenancy. v6 adds per-tenant SLAs with billing.

## Decision
Per-tenant SLAs with uptime, throughput, packet loss, latency metrics. Per-tenant CPU/memory limits at edge. Billing by bytes transferred + connection-hours. QoS guarantees per tenant.

## Consequences
- Positive: Multi-tenant billing, SLA guarantees, resource isolation.
- Negative: Complex metering and billing logic, per-tenant resource overhead.
- Trade-off: Chose both bytes and connection-hours for comprehensive metering.
