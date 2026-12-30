# ADR 0020 — FortiGate-style CLI + REST API for v3 (v3)

## Status
Accepted

## Context
v3 management options: CLI only, REST API only, or both.

## Decision
Both — FortiGate-style CLI (`config router bgp`, `config webfilter`, `config application`, `config sslinspection`, `config flow`, `config proxy`) + REST API (`/api/v1/router/*`, `/api/v1/webfilter/*`, etc.).

## Consequences
- Positive: Familiar to FortiGate admins; programmatic access via API; consistent with v1/v2.
- Negative: Two interfaces to maintain and keep in sync.
- Trade-off: Chose both over one to serve both CLI admins and API-driven automation.
