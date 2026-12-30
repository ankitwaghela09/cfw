# ADR 0025 — Observability: Prometheus + Distributed Tracing (v4)

## Status
Accepted

## Context
v4 adds observability. Options: Prometheus endpoint only, or also remote write / distributed tracing.

## Decision
Prometheus endpoint + remote write, `cfw_` prefix, labels: interface, zone, policy, link, rule. Distributed tracing for packet flow through XDP → nftables → SSL inspection → proxy.

## Consequences
- Positive: Standard observability stack, per-rule and per-link cardinality for detailed analysis.
- Negative: Metrics cardinality can explode with many rules/links, tracing adds per-packet overhead.
- Trade-off: Chose Prometheus + remote write over standalone storage for ecosystem compatibility.
