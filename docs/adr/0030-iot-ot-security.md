# ADR 0030 — IoT/OT Security (v5)

## Status
Accepted

## Context
v5 adds industrial protocol inspection. Options: Modbus TCP only, BACnet/IP only, MQTT only, or all three.

## Decision
All three protocols (Modbus TCP, BACnet/IP, MQTT). Passive handshake analysis for device fingerprinting. Manufacturer + model classification.

## Consequences
- Positive: Protects industrial networks from protocol-specific attacks, passive fingerprinting is non-intrusive.
- Negative: Protocol-specific parsers add code complexity, limited to supported protocols.
- Trade-off: Chose passive fingerprinting over active scanning to avoid disrupting sensitive OT devices.
