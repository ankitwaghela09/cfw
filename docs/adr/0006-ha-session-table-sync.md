# ADR 0006 — HA session-table (conntrack) sync for transparent failover

## Status
Accepted (v2)

## Context
v1 HA (ADR Q9/Q15) uses keepalived VIP failover + config sync via REST API, but session tables are NOT synced. When the master fails, the backup takes the VIP but all existing conntrack entries are lost, so active connections are dropped and clients must re-establish them. For a firewall appliance, transparent failover requires syncing the connection-tracking table from master to backup.

## Decision
Sync nftables conntrack entries from the HA master to the backup peer over the existing REST API sync channel. On master transition, dump conntrack via `nft list conntrack`, serialize entries, push to the backup, and restore via `nft add element` / conntrack netlink.

## Consequences
- Positive: failover is connection-transparent; existing flows survive a master failure.
- Negative: conntrack sync adds state to the HA control plane; a bug could desync peers. Requires nftables conntrack support in the kernel and `nft` binary.
- Trade-off: Chose control-plane conntrack sync (simpler, reuses existing REST sync) over a dedicated netlink conntrack daemon (lower latency but more complex, hard to reverse).

## Reversibility
Moderately hard to reverse — removing conntrack sync reverts HA to non-transparent failover (v1 behavior), which is acceptable but a regression for HA customers.
