# ADR 0029 — Layer 7 Load Balancer (v5)

## Status
Accepted

## Context
v5 adds load balancing. Options: round robin, least connections, or weighted.

## Decision
Least connections, HTTP health checks (5-second interval, 3 consecutive failures before marking down). Transparent SSL termination at LB. ACME-integrated certificate management. Graceful drain on backend removal (30-second default timeout).

## Consequences
- Positive: Efficient load distribution, health-aware routing, SSL termination offloads backends, ACME automates cert management.
- Negative: SSL termination requires cert management complexity, connection draining adds latency on removal.
- Trade-off: Chose least connections over round robin for better load distribution under varying request costs.
