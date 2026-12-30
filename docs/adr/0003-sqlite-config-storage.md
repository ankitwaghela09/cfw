# ADR 0003 — SQLite for configuration storage

## Status
Accepted

## Context
Firewall rules, NAT, VPN tunnels, admin accounts, and API keys need durable storage (Q13). Options were SQLite, PostgreSQL, or flat JSON/YAML files.

## Decision
Use a single SQLite database file for all configuration.

## Consequences
- Positive: zero server daemon, single-file backups/upgrades, simple on an appliance.
- Negative: single writer limitation, no concurrent multi-node writes out of the box; migrating to PostgreSQL later is a real migration (hard to reverse).

## Trade-off
Chose operational simplicity for an appliance over client/server database features, appropriate for a single-node/HA-pair deployment.
