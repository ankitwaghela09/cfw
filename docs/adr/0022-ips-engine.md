# ADR 0022 — Intrusion Prevention System (IPS) (v4)

## Status
Accepted

## Context
v4 adds signature-based intrusion prevention. Options: Suricata rules only, custom cfw rules only, or both.

## Decision
Suricata-compatible rules + custom cfw rules, compiled at startup into Aho-Corasick/trie structures. Per-signature action (drop/alert/pass), XDP fast path for simple drops, userspace AF_XDP for deep inspection.

## Consequences
- Positive: Compatible with existing Suricata rule ecosystems, custom rules for cfw-specific needs, fast path for common attacks.
- Negative: Rule compilation adds startup time, deep inspection adds CPU overhead.
- Trade-off: Chose XDP + AF_XDP hybrid over pure kernel nftables for IPS performance at 10 Gbps.
