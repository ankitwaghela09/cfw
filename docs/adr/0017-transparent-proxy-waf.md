# ADR 0017 — Transparent HTTP proxy + WAF (v3)

## Status
Accepted

## Context
Proxy options: transparent, explicit, reverse proxy/WAF.

## Decision
Transparent HTTP proxy via nftables redirect + WAF (OWASP Top 10 + custom rules), 1MB body limit, threshold-based blocking.

## Consequences
- Positive: No client configuration needed; OWASP coverage; custom rules for site-specific needs.
- Negative: Requires traffic interception; CPU-intensive for large bodies.
- Trade-off: Chose transparent proxy over explicit for zero-touch deployment.
