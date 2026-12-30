# ADR 0079 — IoT/OT Device Fingerprinting (v7)

## Status
Accepted

## Context
v7 adds IoT/OT security. v7 adds passive fingerprinting for industrial protocols.

## Decision
Passive handshake analysis for Modbus, BACnet, MQTT, PROFINET devices with manufacturer+model classification.

## Consequences
- Positive: Non-intrusive device identification, OT security visibility
- Negative: Limited to supported protocols
- Trade-off: Chose passive fingerprinting over active scanning for safety
