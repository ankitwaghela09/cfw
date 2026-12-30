# ADR 0016 — NetFlow v9 + IPFIX flow monitoring (v3)

## Status
Accepted

## Context
Flow monitoring protocol options: NetFlow v9, IPFIX, sFlow, or combination.

## Decision
NetFlow v9 + IPFIX, exported to multiple external collectors, 60s active/15s inactive timeout, no sampling (adaptive: drop newest if queue overloaded).

## Consequences
- Positive: Industry-standard export; multiple collector redundancy; no sampling overhead under normal load.
- Negative: External collector required; storage not on appliance.
- Trade-off: Chose export-only over built-in storage to keep the appliance lean.
