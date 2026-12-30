# ADR 0001 — Linux nftables as the data plane

## Status
Accepted

## Context
The appliance needs a packet-filtering data plane on Linux (Q2 settled: Linux base OS; Q5 settled: kernel nftables to start). Options were:
- Kernel nftables/iptables — simplest, most observable, standard tooling.
- Userspace DPDK/XDP — higher throughput potential, but much more complex to build, debug, and integrate with NAT/VPN.

## Decision
Use kernel nftables as the initial data plane, with rules rendered via direct `nft` CLI calls from the Go backend (Q16). Re-evaluate DPDK/XDP in V2 only if throughput measurements demand it.

## Consequences
- Positive: fast to build, easy to observe with standard tools, no C bindings, straightforward NAT/VPN integration.
- Negative: throughput ceiling lower than userspace; a future switch to DPDK would be a near-rewrite of the data plane (hard to reverse).

## Trade-off
Chose operational simplicity and build speed over peak throughput, appropriate for the 1–10 Gbps SMB/mid-enterprise target (Q3).
