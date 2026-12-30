# ADR 0076 — SD-WAN Orchestrator (v8)

## Status
Accepted

## Context
v7 added SD-WAN link selection. v8 adds centralized orchestration for multi-site SD-WAN deployment.

## Decision
Centralized SD-WAN orchestrator with site templates, zero-touch deployment, and multi-site policy management.

## Consequences
- Positive: Centralized management, zero-touch deployment, consistent policy across sites
- Negative: Central orchestrator is single point of failure (mitigated by HA)
- Trade-off: Chose centralized orchestrator over distributed consensus for simplicity
