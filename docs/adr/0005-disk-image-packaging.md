# ADR 0005 — Full Debian disk image as the appliance install medium

## Status
Accepted

## Context
The turnkey appliance needs a build and packaging format (Q35). Options were Debian `.deb` packages only, or a full disk image built with debootstrap + Packer.

## Decision
Build a full Debian disk image via debootstrap + Packer, with `.deb` packages for the Go binaries inside it.

## Consequences
- Positive: true turnkey experience, controlled base OS and hardening, reproducible installs.
- Negative: larger build artifacts, slower build pipeline than `.deb`-only.

## Trade-off
Chose turnkey deployability over build speed, matching the "FortiGate appliance" intent.
