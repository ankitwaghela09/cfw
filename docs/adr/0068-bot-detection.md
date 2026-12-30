# ADR 0068 — Bot Detection (v7)

## Status
Accepted

## Context
v7 adds bot detection for automated traffic (credential stuffing, scraping, DDoS bots). Options: behavioral analysis only, IP reputation only, or both.

## Decision
Both — behavioral analysis (rate limiting, pattern detection) AND IP reputation lists.

## Consequences
- Positive: Comprehensive bot detection — behavioral catches new bots, reputation blocks known bad actors
- Negative: Requires maintaining reputation lists, behavioral analysis can false positive
- Trade-off: Chose both for comprehensive coverage
