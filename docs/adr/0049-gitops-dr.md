# ADR 0049 — GitOps Configuration Management (v7)

## Status
Accepted

## Context
v5 added GitOps config sync. v7 evolves this to full infrastructure-as-code with drift auto-remediation.

## Decision
Full IaC with drift auto-remediation (auto-correct config drift from Git).

## Consequences
- Positive: Operational simplicity, consistent config across enforcement points, auto-remediation of drift
- Negative: Auto-remediation could cause unintended changes if not carefully controlled
- Trade-off: Chose full IaC with auto-remediation over pull-based sync for operational simplicity
