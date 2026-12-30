# ADR 0050 — Observability: eBPF + Distributed Tracing (v7)

## Status
Accepted

## Context
v5 added Prometheus metrics. v6 added eBPF observability at edge nodes. v7 evolves this further.

## Decision
Yes — eBPF-based deep observability + distributed tracing. OpenTelemetry standard, export to both Jaeger and Zipkin.

## Consequences
- Positive: Deep packet-level visibility, distributed trace context across edge-to-orchestrator
- Negative: Kernel 5.10+ requirement excludes older hardware, eBPF complexity
- Trade-off: Chose eBPF over userspace tracing for performance and kernel-level visibility
