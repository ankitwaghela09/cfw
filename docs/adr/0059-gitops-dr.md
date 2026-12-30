# ADR 0059 — GitOps DR (v7)

## Status
Accepted

## Context
v5 added GitOps config sync. v6 added multi-region DR. v7 evolves this further.

## Decision
Full IaC with drift auto-remediation (auto-correct config drift from Git).

## Consequences
- Positive: Vendor-neutral Git support, human-readable YAML, secrets never in Git
- Negative: Generic Git lacks some platform features (PR reviews, status checks)
- Trade-off: Chose generic Git over GitHub/GitLab-specific for vendor neutrality
