# ADR 0097 — Threat-Intel Auto-Update Service (v8/P1)

## Status
Accepted

## Context
v8 P1 adds FortiGuard-style threat intelligence. `pkg/ips`, `pkg/antivirus`, and `pkg/dnsfilter` have update URLs but no updater daemon to fetch and apply new signatures/definitions/categories.

## Decision
Add `pkg/threatintel`: an `Updater` managing update sources (ips_signature, antivirus, url_category) with CRUD, enable/disable, validation, scheduled update loop (per-source interval), immediate on-demand updates, version tracking, consumer registration (components consume updates for a source type), and consumer notification on successful update. Simulates feed fetching; real HTTP fetch + signature parsing deferred to integration with each consumer package.

## Consequences
- Positive: Centralized update management; version tracking; consumers always know the applied version; extensible source types.
- Negative: Update simulation only in v8; no actual HTTP download or cryptographic signature verification yet.
- Trade-off: Consumer registration is pull-based (updater notifies consumers on success); consumers apply definitions themselves.
