# ADR 0027 — AI/ML Threat Detection (v5)

## Status
Accepted

## Context
v5 adds AI/ML-based threat detection to complement signature-based (IPS) and rule-based (firewall) detection. Options: cloud-only ML, on-device inference, or hybrid.

## Decision
On-device XDP inference with isolation forest for anomaly detection. Model format: ONNX. Model storage: local appliance storage with central model registry sync. Training data: appliance historical traffic. Retraining: weekly. False positives: auto-alert only, human approval for blocking.

## Consequences
- Positive: Low latency (on-device), works offline, privacy-preserving (traffic doesn't leave appliance), anomaly detection catches zero-day threats.
- Negative: Limited model complexity on appliance, requires retraining pipeline, false positives need human oversight.
- Trade-off: Chose on-device inference over cloud-only for low latency and privacy; chose isolation forest over LLM for efficiency and interpretability.
