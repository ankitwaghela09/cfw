# ADR 0019 — SQLite config schema for v3 (v3)

## Status
Accepted

## Context
v3 features need config storage. Options: same SQLite DB (ADR 0003) with separate tables, or separate database.

## Decision
Same SQLite DB, separate tables per v3 feature (routing, webfilter, appfilter, sslinspection, flow, proxy), schema versioning with migration script.

## Consequences
- Positive: Single backup/restore file; unified config model; schema versioning enables safe upgrades.
- Negative: Single DB can become a bottleneck under high write load.
- Trade-off: Chose single SQLite DB over separate DBs for operational simplicity (ADR 0003 pattern).
