# ADR 0014 — SNI-based HTTPS web filter (v3)

## Status
Accepted

## Context
v3 adds web filtering. Options: DNS-based blocking, SNI-based filtering, or full SSL inspection + URL category.

## Decision
SNI-based HTTPS filtering + URL category database (commercial feed + local custom categories, hourly updates). Full SSL inspection (ADR 0015) is separate and deeper.

## Consequences
- Positive: Works without decrypting traffic; low CPU overhead; catches most HTTPS sites by SNI.
- Negative: SNI can be hidden (ECH/Encrypted Client Hello); doesn't inspect full URL path.
- Trade-off: Chose SNI-based over full MITM for the base web filter to avoid CA deployment complexity; full SSL inspection available as a deeper option.
