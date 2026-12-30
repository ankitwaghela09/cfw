# ADR 0008 — A/B firmware upgrades with rollback

## Status
Accepted (v2)

## Context
v1 firmware upgrades (ADR 0004) are in-place Debian package upgrades with a mandatory config backup first. A failed upgrade can leave the appliance unbootable until manually restored from backup. A/B partitioning provides atomic upgrades: the new image is written to the passive partition, the boot flag is flipped, and if the new firmware fails to boot, the appliance automatically falls back to the previous partition.

## Decision
Implement A/B partitioning at the appliance disk-image level (packaging build) with a userspace partition manager in Go (`pkg/upgrade`) that:
- Tracks active vs. passive partition
- Exposes REST API endpoints: `POST /api/v1/upgrade`, `POST /api/v1/rollback`, `GET /api/v1/upgrade/status`
- Writes the new firmware image to the passive partition during upgrade
- Flips the boot flag to the passive partition after successful write
- Requires a "booted" confirmation after first successful boot; if not confirmed within a timeout, auto-rolls back to the previous partition

## Consequences
- Positive: atomic, reversible upgrades; automatic rollback on boot failure; no manual recovery needed.
- Negative: doubles firmware storage (two full partitions), more complex build image (two rootfs partitions, shared data partition), and a bootloader that understands A/B switching.
- Trade-off: Chose A/B partitions over in-place upgrades (v1) for upgrade safety, accepting doubled storage and build complexity as the cost of automatic rollback.

## Reversibility
Hard to reverse — switching back to in-place upgrades would require reimaging the appliance with a single-partition disk image and removing the A/B bootloader logic. Acceptable because A/B is the standard pattern for appliance firmware.
