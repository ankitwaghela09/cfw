# ADR 0021 — VRF / Multi-tenancy (v4)

## Status
Accepted

## Context
v4 adds multi-tenancy to the appliance. Options: single routing table with VRF tags, or per-VRF route tables.

## Decision
Per-VRF route tables with explicit export/import route-leaking policies for shared services. Up to 64 VRFs per appliance. Separate BGP/OSPF instances per VRF.

## Consequences
- Positive: Complete tenant isolation, no route leak accidents, independent routing policies per tenant.
- Negative: More memory (duplicate route tables), more complex config (per-VRF BGP/OSPF).
- Trade-off: Chose per-VRF tables over tagged single table for strong isolation — appropriate for a multi-tenant appliance product.
