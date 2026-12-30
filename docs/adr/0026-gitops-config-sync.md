# ADR 0026 — GitOps Config Sync (v4)

## Status
Accepted

## Context
v4 adds GitOps config management. Options: GitHub/GitLab-specific, or generic Git (SSH/HTTPS).

## Decision
Generic Git (SSH/HTTPS), YAML format (JSON accepted), 5-minute sync, hash-based change detection + full diff on change, encrypted secrets (age/sops), alert-on-drift + optional auto-rollback.

## Consequences
- Positive: Vendor-neutral Git support, human-readable YAML, secrets never in Git.
- Negative: Generic Git lacks some platform features (PR reviews, status checks).
- Trade-off: Chose generic Git over GitHub/GitLab-specific for vendor neutrality and self-hosted flexibility.
