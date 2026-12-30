# ADR 0047 — AI/ML Threat Detection Enhancement (v7)

## Status
Accepted

## Context
v5 added AI/ML threat detection with isolation forest. v7 evolves this for more advanced threat detection capabilities.

## Decision
Keep human-in-the-loop for blocking, auto-alert only for detection. Edge inference with central model sync (local inference, central model updates). No autonomous remediation without human approval.

## Consequences
- Positive: Safe default, prevents false positives from causing outages, human oversight maintained
- Negative: Slower response time for blocking threats
- Trade-off: Chose human-in-the-loop over full automation for safety
