# ADR 0028 — API Gateway (v5)

## Status
Accepted

## Context
v5 adds full API management. Options: OAuth2/OIDC only, API keys only, or both.

## Decision
Both OAuth2/OIDC + API keys, token bucket rate limiting. Path-based + header-based routing. Response caching only, 300-second default TTL. Percentage-based canary deployments.

## Consequences
- Positive: Turns cfw into an API security gateway, flexible auth for different client types, rate limiting protects backends.
- Negative: Adds complexity, caching can serve stale content, two auth models to maintain.
- Trade-off: Chose both auth models over single for flexibility across user and machine clients.
