# ADR 0057 — AI/ML Auto-remediation (v7)

## Status
Accepted

## Context
v5 added AI/ML threat detection. v6 added edge AI inference. v7 evaluates auto-remediation.

## Decision
Auto-alert only, NO auto-remediation (keep human-in-the-loop).

## Consequences
- Positive: Prevents false positives from causing outages, human oversight maintained
- Negative: Slower response time for blocking threats
- Trade-off: Chose human-in-the-loop over full automation for safety
