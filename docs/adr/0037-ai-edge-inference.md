# ADR 0037 — Edge AI Inference (v6)

## Status
Accepted

## Context
v5's AI/ML runs inference centrally. v6 moves inference to edge nodes for low-latency threat detection.

## Decision
Edge nodes run AI inference locally (isolation forest, ONNX models). Central orchestrator syncs trained models to edges. Human-in-the-loop for blocking (auto-alert only). Weekly model retraining on central, pushed to edges.

## Consequences
- Positive: Low-latency threat detection at edge, works offline, privacy-preserving.
- Negative: Edge compute overhead, model synchronization complexity.
- Trade-off: Chose edge inference over cloud-only for low latency; kept human-in-the-loop for safety.
