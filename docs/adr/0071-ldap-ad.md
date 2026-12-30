# ADR 0071 — LDAP/AD Integration (v7)

## Status
Accepted

## Context
v7 adds user identity management. Options: simple bind authentication only, or full LDAP group synchronization.

## Decision
Both — simple bind authentication + full LDAP group synchronization.

## Consequences
- Positive: Flexible authentication — simple bind for quick setup, group sync for policy-based access
- Negative: LDAP synchronization adds complexity
- Trade-off: Chose both for flexibility
