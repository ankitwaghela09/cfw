# ADR 0067 — Anti-Spam / Email Security (v7)

## Status
Accepted

## Context
v7 adds email security. Options: SMTP only, or SMTP + POP3/IMAP.

## Decision
SMTP only (incoming/outgoing mail relay). Spam detection: RBL + Bayesian filtering.

## Consequences
- Positive: Simpler implementation, covers email relay use case
- Negative: No POP3/IMAP inspection (client-side email not scanned)
- Trade-off: Chose SMTP only for simplicity — most email filtering happens at relay
