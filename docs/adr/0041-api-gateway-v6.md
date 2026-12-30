# ADR 0041 — API Gateway v6 (v6)

## Status
Accepted

## Context
v5 added API Gateway with OAuth2/API keys. v6 adds GraphQL and WebSocket support.

## Decision
Add GraphQL schema validation and WebSocket proxying to API Gateway. Response caching (300s default TTL). Percentage-based canary deployments.

## Consequences
- Positive: Modern API protocol support, flexible client queries via GraphQL.
- Negative: GraphQL complexity, WebSocket stateful connection tracking.
- Trade-off: Chose both GraphQL and WebSocket for complete API coverage.
