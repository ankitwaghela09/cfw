# ADR 0052 — Edge AI Inference (v7)

## Status
Accepted

## Context
v5 added AI/ML threat detection. v6 added edge AI inference. v7 evolves this further.

## Decision
Edge inference with central model sync (local inference, central model updates).

## Consequences
- Positive: Low-latency threat detection at edge nodes, works offline, privacy-preserving
- Negative: Edge compute overhead, model synchronization complexity
- Trade-off: Chose edge inference over cloud-only for low latency
