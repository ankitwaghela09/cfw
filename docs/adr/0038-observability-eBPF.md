# ADR 0038 — eBPF Observability (v6)

## Status
Accepted

## Context
v5 added Prometheus metrics. v6 adds eBPF-based deep observability and distributed tracing.

## Decision
eBPF programs run at edge nodes (kernel 5.10+ required). OpenTelemetry standard for distributed tracing. Export to Jaeger + Zipkin. Edge nodes report metrics/traces to orchestrator via mTLS.

## Consequences
- Positive: Deep packet-level visibility, distributed trace context across edge-to-orchestrator.
- Negative: Kernel 5.10+ requirement excludes older hardware, eBPF complexity.
- Trade-off: Chose eBPF over userspace tracing for performance and kernel-level visibility.
