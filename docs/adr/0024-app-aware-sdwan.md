# ADR 0024 — Application-Aware SD-WAN (v4)

## Status
Accepted

## Context
v4 adds application-aware link selection. Options: DSCP marking + SD-WAN reads class, or direct app-filter-to-SD-WAN API.

## Decision
App filter marks DSCP, SD-WAN reads DSCP class for link selection. All three metrics (latency/jitter/loss) with per-application thresholds.

## Consequences
- Positive: Loose coupling between app filter and SD-WAN, DSCP is standard and works across network devices.
- Negative: DSCP can be remarked by intermediate devices, limited to 64 classes.
- Trade-off: Chose DSCP marking over direct API for network-standard interoperability.
