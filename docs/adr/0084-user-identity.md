# ADR 0084 — User Identity & Access (v7)

## Status
Accepted

## Context
v7 adds user identity management. v7 adds full RADIUS/LDAP/SAML identity provider.

## Decision
Full RADIUS/LDAP/SAML identity provider integration.

## Consequences
- Positive: Centralized user management, SSO, group-based policies
- Negative: Additional complexity, dependency on external identity providers
- Trade-off: Chose full external auth integration for enterprise readiness
