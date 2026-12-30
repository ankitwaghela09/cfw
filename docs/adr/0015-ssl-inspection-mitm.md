# ADR 0015 — Full MITM SSL inspection (v3)

## Status
Accepted

## Context
SSL inspection options: none, SNI-only, or full MITM decrypt/re-encrypt.

## Decision
Full MITM SSL inspection with custom CA (self-generated or imported), TLS 1.2/1.3, EC P-256 CA key, pinning exceptions for sensitive sites.

## Consequences
- Positive: Enables application filter and web filter over encrypted content; complete visibility.
- Negative: Requires CA trust deployment to all clients; privacy concerns; pinning exceptions needed for banking/healthcare; CPU-intensive.
- Trade-off: Chose full MITM over SNI-only for deep inspection; accepted the operational complexity of CA management.
