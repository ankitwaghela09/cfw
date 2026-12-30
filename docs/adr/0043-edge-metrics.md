# ADR 0043 — Edge Metrics Retention (v6)

## Status
Accepted

## Context
v5 added Prometheus metrics. v6 defines retention policies for edge metrics and traces.

## Decision
30 days metrics retention, 7 days traces retention. Edge nodes report to orchestrator via mTLS. Alerting at orchestrator only (edge does not alert locally).

## Consequences
- Positive: Centralized alerting, consistent retention policy.
- Negative: Edge nodes cannot alert independently if orchestrator unreachable.
- Trade-off: Chose centralized alerting for simplicity and consistent alerting rules.
