# ADR 0056 — Edge Orchestration (v7)

## Status
Accepted

## Context
v6 added edge orchestration. v7 evolves this to Zero Trust control plane.

## Decision
Centralized control plane running as cfw instance with enforcement point management API. Enforcement points pull config via mTLS-protected REST API. Heartbeat every 10 seconds, mark offline after 3 missed (30s). Firmware upgrades pushed via A/B upgrade per enforcement point.

## Consequences
- Positive: Simple operational model, consistent with existing cfw CLI/API patterns
- Negative: Orchestrator must scale to many enforcement points; regional sub-orchestrators deferred to v8
- Trade-off: Chose centralized over distributed consensus for simplicity
