# ADR 0042 — Edge Firmware Updates (v6)

## Status
Accepted

## Context
v5 added A/B firmware upgrades for single appliance. v6 extends to edge node fleet.

## Decision
Orchestrator pushes firmware to edge nodes via A/B upgrade per edge. Edge nodes diskless PXE boot. Zero-touch provisioning with device certificate.

## Consequences
- Positive: Zero-touch deployment, centralized firmware management, rollback via A/B.
- Negative: Orchestrator must manage many edge firmware images, network bandwidth for distribution.
- Trade-off: Chose diskless PXE boot for simplicity of edge deployment.
