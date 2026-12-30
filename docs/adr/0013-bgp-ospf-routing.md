# ADR 0013 — BGP + OSPF routing (v3)

## Status
Accepted

## Context
v3 adds dynamic routing to the appliance. Options: BGP only, OSPF only, BGP+OSPF, or BGP+OSPF+RIP/EIGRP.

## Decision
Implement BGP (eBGP + iBGP, communities, route redistribution) + OSPF (single area 0, ABR, MD5 auth) in a single Go process with a custom implementation.

## Consequences
- Positive: Covers enterprise (OSPF) and ISP peering (BGP) use cases; single process simplifies config and sync.
- Negative: Custom implementation is substantial work; no battle-tested daemon (gobgp/frr) reuse.
- Trade-off: Chose custom Go implementation over gobgp/frr to keep the appliance self-contained with a single binary and unified config model.
