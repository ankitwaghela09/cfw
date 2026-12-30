# ADR 0088 — Geolocation Blocking (v7)

## Status
Accepted

## Context
v7 adds country/region IP blocking.

## Decision
GeoIP-based country/region blocking.

## Consequences
- Positive: Block traffic from specific countries, compliance
- Negative: GeoIP database maintenance, potential false positives
- Trade-off: Chose GeoIP blocking for threat prevention
