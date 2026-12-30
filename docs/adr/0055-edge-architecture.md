# ADR 0055 — Edge Node Architecture (v7)

## Status
Accepted

## Context
v6 introduced edge nodes. v7 evolves this to enforcement points.

## Decision
Lightweight enforcement agents (Go binary, <50MB) reporting to central Zero Trust control plane via mTLS. Star topology (enforcement point to control plane only).

## Consequences
- Positive: Centralized management, zero-touch deployment, consistent policy across enforcement points
- Negative: Central control plane is single point of failure (mitigated by v5/v6 HA)
- Trade-off: Chose star topology over mesh for simpler security model
