# ADR 0009 — Full SD-WAN with health-check link selection

## Status
Accepted (v2)

## Context
v1 WAN failover (ADR Q31) is active/backup + per-policy routing only — no health checking, no link metrics, no load balancing. When the primary SFP+ uplink fails, traffic stops until manual intervention. Customers want automatic link failover based on health checks, per-policy link selection, and load balancing across the 2x SFP+ uplinks.

## Decision
Implement SD-WAN as a link-manager layer that:
- Tracks multiple WAN links (interface, gateway, weight, status)
- Performs periodic health checks (ICMP ping, TCP connect, HTTP GET) per link
- Maintains link metrics (latency, packet loss, uptime)
- Selects the best link per traffic class / policy (best-latency, least-loss, or round-robin)
- Installs forwarding rules via nftables (mark-based routing) to steer traffic
- Fails over to the next-healthiest link when the active link degrades
- Exposes REST API: `GET/POST /api/v1/sdwan/links`, `GET /api/v1/sdwan/status`

## Consequences
- Positive: automatic failover without manual intervention, load balancing across uplinks, per-policy link steering for critical vs. bulk traffic.
- Negative: added complexity in the data plane (mark-based routing), health-check overhead, risk of flapping if thresholds are too aggressive.
- Trade-off: Chose mark-based nftables routing (integrates with existing nftables data plane, ADR 0001) over separate ip rule/ip route tables (more traditional but harder to integrate with the unified rule model).

## Reversibility
Moderate — removing SD-WAN reverts to active/backup + per-policy routing (v1 behavior). Health-check state and link metrics are lost, but basic forwarding continues.
