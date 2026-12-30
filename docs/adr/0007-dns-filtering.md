# ADR 0007 — DNS filtering (block/allow lists + categories)

## Status
Accepted (v2)

## Context
v1 DNS (ADR Q28) provides a forwarding resolver + split-horizon DNS only. No filtering of DNS queries/responses. Customers want to block malware, phishing, and ad domains at the DNS layer as a first line of defense, with category-based blocking and custom allow/block lists.

## Decision
Implement DNS filtering as a response-modifying proxy in front of the forwarding resolver:
- Maintain block lists (domain suffixes) and allow lists (exact domains bypass block)
- Support category lists (malware, phishing, ads, etc.) loaded from package files
- Log all blocked queries with client IP, queried domain, and category
- Return NXDOMAIN or a configurable block page IP for blocked queries
- Statistics counters per category for the GUI/dashboard

## Consequences
- Positive: defense-in-depth, blocks threats before connection established, category reporting for GUI.
- Negative: adds latency to DNS queries (proxy in path), requires maintaining category lists, risk of false positives blocking legitimate domains.
- Trade-off: Chose response-proxy filtering (simple, works with any upstream resolver) over inline DNS firewall rules in nftables (complex, limited to IP/port matching, cannot inspect DNS payload).

## Reversibility
Moderate — removing DNS filtering reverts to pure forwarding resolver (v1 behavior). Block lists can be cleared without code changes.
