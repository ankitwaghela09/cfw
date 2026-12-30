# ADR 0065 — Antivirus Scanning (v7)

## Status
Accepted

## Context
v7 adds antivirus scanning to complement IPsec/VPN and firewall inspection. Options: ClamAV integration, custom signature engine, or both.

## Decision
Integrate ClamAV for virus signature scanning with custom signature support. ClamAV provides mature virus definitions; custom signatures allow cfw-specific threat detection.

## Consequences
- Positive: Mature virus definitions, regular updates, proven detection engine
- Negative: Additional dependency (ClamAV daemon), resource overhead for scanning
- Trade-off: Chose ClamAV integration over custom engine for mature signature database
