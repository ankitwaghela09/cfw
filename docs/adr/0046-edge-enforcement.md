# ADR 0046 — Enforcement Point Architecture (v7)

## Status
Accepted

## Context
v6 introduced dedicated edge nodes running as lightweight appliances managed by a central orchestrator. v7 extends this to a full distributed enforcement point model where enforcement points run as lightweight agents managed by a central Zero Trust control plane.

## Decision
Lightweight enforcement agents (Go binary, <50MB) reporting to central Zero Trust control plane via mTLS. Star topology (enforcement point to control plane only).

## Consequences
- Positive: Centralized management, zero-touch deployment, consistent policy across enforcement points
- Negative: Central control plane is single point of failure (mitigated by v5/v6 HA)
- Trade-off: Chose star topology over mesh for simpler security model and easier troubleshooting
