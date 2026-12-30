# ADR 0018 — nftables + XDP data plane (v3)

## Status
Accepted

## Context
v3 packet processing options: nftables only, XDP only, both, or nftables + XDP + DPDK.

## Decision
nftables + XDP fast path (from v2), no DPDK yet.

## Consequences
- Positive: XDP handles simple drop/allow at ~24-100+ Mpps; nftables handles complex stateful rules; DPDK's operational complexity avoided.
- Negative: Two data planes to maintain; SSL inspection CPU-intensive even with XDP.
- Trade-off: Chose XDP over DPDK for lower operational invasiveness; DPDK deferred to v4 if 10 Gbps SSL inspection demands it.
