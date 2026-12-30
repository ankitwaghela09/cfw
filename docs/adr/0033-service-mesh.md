# ADR 0033 — Service Mesh Integration (v5)

## Status
Accepted

## Context
v5 adds service-to-service security. Options: sidecar per pod, daemon-set per node, or gateway-only.

## Decision
Sidecar per pod. Integrate with existing PKI (Vault, cert-manager) for certificate management. 24-hour certificate rotation.

## Consequences
- Positive: Fine-grained service-to-service security, leverages existing PKI infrastructure.
- Negative: Sidecar overhead (resource usage, complexity), requires Kubernetes.
- Trade-off: Chose sidecar per node over daemon-set for finer-grained control and per-service policies.
