# ADR 0078 — Deception / Honeypot (v7)

## Status
Accepted

## Context
v7 adds deception technology for detecting lateral movement.

## Decision
Decoy services (SSH, RDP, SMB, databases) with alerting for access attempts.

## Consequences
- Positive: Early detection of lateral movement, threat intelligence
- Negative: Requires careful isolation, resource overhead
- Trade-off: Chose lightweight honeypot services over full deception platform
