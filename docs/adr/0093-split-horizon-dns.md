# ADR 0093 — Split-Horizon DNS (v8)

## Status
Proposed

## Context
Original v7 goal listed split-horizon DNS but it was never implemented. `pkg/dnsfilter` does block/allow but has no views by source zone. FortiGate resolves the same domain to different IPs depending on requester zone.

## Decision
Add `pkg/dnssplit`: DNS views keyed by source zone/interface; same domain → different IP per view. Integrates with `pkg/dnsfilter` (block/allow applies across all views).

## Consequences
- Positive: Internal clients get private IPs; external clients get public IPs for same name.
- Negative: Requires source-zone awareness in DNS request path.
- Trade-off: Built-in view resolver rather than forwarding to external split-horizon server.
