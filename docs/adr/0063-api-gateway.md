# ADR 0063 — API Gateway v7 (v7)

## Status
Accepted

## Context
v5 added API Gateway. v6 added GraphQL and WebSocket proxying. v7 evolves this further.

## Decision
Yes — add GraphQL schema validation and WebSocket proxying.

## Consequences
- Positive: Modern API protocol support, flexible client queries via GraphQL
- Negative: GraphQL complexity, WebSocket stateful connection tracking
- Trade-off: Chose both GraphQL and WebSocket for complete API coverage
