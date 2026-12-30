# ADR 0082 — Email Security / Antispam (v7)

## Status
Accepted

## Context
v7 adds email security. v7 adds SMTP gateway with antispam.

## Decision
SMTP gateway with SpamAssassin-style filtering and quarantine.

## Consequences
- Positive: Email security at perimeter, spam/phishing protection
- Negative: Additional mail flow complexity, false positives possible
- Trade-off: Chose SMTP gateway approach for perimeter protection
