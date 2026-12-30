# ADR 0035 — Distributed Edge Architecture (v6)

## Status
Accepted

## Context
v6 transforms cfw from single-appliance to distributed edge architecture. Edge nodes are lightweight Go binaries managed by a central orchestrator cfw instance.

## Decision
Lightweight Go edge agent (<50MB) reporting to central orchestrator via mTLS-protected REST/gRPC API. Edge nodes boot diskless via PXE. Zero-touch provisioning with device certificate. Star topology (edge-to-orchestrator only, no edge-to-edge mesh).

## Consequences
- Positive: Centralized management, zero-touch deployment, consistent policy across edges.
- Negative: Central orchestrator is single point of failure (mitigated by v5 HA), edge depends on network connectivity.
- Trade-off: Chose star topology over mesh for simpler security model and easier troubleshooting.
