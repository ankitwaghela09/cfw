# ADR 0036 — Edge Orchestration (v6)

## Status
Accepted

## Context
How edge nodes are managed by the central cfw instance.

## Decision
Centralized orchestrator running as cfw instance with edge management API. Edge nodes pull config via mTLS-protected REST API. Heartbeat every 10 seconds, mark offline after 3 missed (30s). Firmware upgrades pushed via A/B per edge node.

## Consequences
- Positive: Simple operational model, consistent with existing cfw CLI/API patterns.
- Negative: Orchestrator must scale to many edges; regional sub-orchestrators deferred to v7.
- Trade-off: Chose centralized over distributed consensus for simplicity.
