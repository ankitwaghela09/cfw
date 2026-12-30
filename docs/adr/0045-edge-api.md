# ADR 0045 — Edge API Surface (v6)

## Status
Accepted

## Context
v5 added REST API at central cfw. v6 defines edge node API surface.

## Decision
Edge nodes expose read-only REST API subset (status, config read, metrics). Full config write access only via orchestrator. Edge-to-orchestrator communication via mTLS.

## Consequences
- Positive: Edge nodes can operate independently for reads, writes centrally controlled.
- Negative: Edge cannot be fully configured independently.
- Trade-off: Chose read-only edge API for security and consistency.
