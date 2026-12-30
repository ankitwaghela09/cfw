# ADR 0044 — Edge Resource Limits (v6)

## Status
Accepted

## Context
v4 added VRF multi-tenancy. v6 adds per-tenant resource limits at edge nodes.

## Decision
Per-tenant CPU/memory limits at edge nodes. Enforced via cgroups/resource quotas. Tenants exceeding limits are throttled, not dropped.

## Consequences
- Positive: Tenant isolation, prevents noisy neighbor problems.
- Negative: Additional overhead for resource tracking and enforcement.
- Trade-off: Chose throttling over dropping to avoid service disruption.
