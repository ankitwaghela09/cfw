# ADR 0089 — Reputation Filtering (v7)

## Status
Accepted

## Context
v7 adds reputation filtering for known bad URLs/IPs/domains.

## Decision
FortiGuard-style reputation database integration.

## Consequences
- Positive: Known bad IP/domain blocking, threat intelligence
- Negative: Requires reputation database updates, potential false positives
- Trade-off: Chose reputation database integration for proactive threat prevention
