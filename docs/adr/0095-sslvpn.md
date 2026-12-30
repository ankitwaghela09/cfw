# ADR 0095 — SSL VPN (web + tunnel mode) (v8)

## Status
Proposed

## Context
`pkg/vpn` covers IPsec + WireGuard only. FortiGate's SSL VPN (web mode portal + tunnel mode) is a key remote-access feature, used with FortiClient.

## Decision
Add `pkg/sslvpn`: web-mode portal (bookmarks to internal HTTP/RDP/VNC resources, proxied) and tunnel-mode (TLS-based tunnel, client config export, split tunneling). Auth via local users, `pkg/ldap`, RADIUS. Certs via `pkg/pki`.

## Consequences
- Positive: Full remote-access VPN parity (IPsec/WireGuard/SSL).
- Negative: Web-mode proxy adds complexity; tunnel mode needs TUN device integration.
- Trade-off: Web mode first (pure Go), tunnel mode second (TUN integration).
