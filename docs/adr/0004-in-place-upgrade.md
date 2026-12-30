# ADR 0004 — In-place firmware upgrade with mandatory config backup

## Status
Accepted

## Context
Appliance firmware needs an upgrade path (Q32). Options were in-place Debian package upgrade or A/B partitions with rollback.

## Decision
Perform in-place upgrades, with a mandatory config backup before every upgrade. A/B partitioning deferred.

## Consequences
- Positive: simpler build pipeline, no doubled storage, no bootloader complexity.
- Negative: a failed upgrade can leave the appliance unbootable until restored from backup; rollback requires reimaging.

## Trade-off
Chose simplicity and storage efficiency over upgrade safety, with the config backup as the primary recovery mechanism.
