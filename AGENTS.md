# cfw — Custom Firewall (FortiGate-like appliance)

## Project codes
`cfw` — see `D:\personal\AGENTS.md` Current Project Codes table.

## Structure
- `cmd/cfwd` — Go daemon (REST API, nftables renderer, HA sync)
- `cmd/cfwctl` — Go CLI (FortiGate-style `config`/`set`/`get`/`diag`)
- `pkg/nftables` — nftables rule rendering
- `pkg/policy` — firewall policy model (first-match, top-down)
- `pkg/ha` — keepalived/VRRP VIP failover + config sync
- `pkg/vpn` — IPsec + WireGuard tunnel management
- `pkg/acme` — ACME/Let's Encrypt certificate client + auto-renewal
- `pkg/dataplane/xdp` — XDP/eBPF fast-path data plane (Linux)
- `pkg/router` — BGP + OSPF dynamic routing (v3)
- `pkg/webfilter` — SNI/URL category web filtering (v3)
- `pkg/appfilter` — Signature-based application identification (v3)
- `pkg/sslinspection` — Full MITM SSL inspection (v3)
- `pkg/flow` — NetFlow v9 + IPFIX exporter (v3)
- `pkg/proxy` — Transparent HTTP proxy + WAF (v3)
- `pkg/vrf` — VRF/multi-tenancy with route leaking (v4)
- `pkg/ips` — Intrusion Prevention System with Suricata-compatible rules (v4)
- `pkg/ztna` — Zero Trust Network Access with OIDC + mTLS (v4)
- `pkg/observability` — Prometheus metrics + distributed tracing (v4)
- `pkg/gitops` — GitOps config sync from Git repo (v4)
- `pkg/ai` — AI/ML threat detection with isolation forest (v5)
- `pkg/apigw` — API Gateway with OAuth2/API keys + rate limiting (v5)
- `pkg/lb` — Layer 7 load balancer with least-connections (v5)
- `pkg/iot` — IoT/OT security (Modbus, BACnet, MQTT) (v5)
- `pkg/pqc` — Post-quantum cryptography (Kyber/Dilithium) (v5)
- `pkg/dr` — Disaster Recovery with active-active HA (v5)
- `pkg/sm` — Service Mesh with sidecar + mTLS (v5)
- `pkg/compliance` — PCI-DSS/HIPAA/GDPR compliance automation (v5)
- `pkg/edge` — Edge node agent with heartbeat/config sync/firmware (v6)
- `pkg/edgeai` — Edge AI inference with isolation forest (v6)
- `pkg/edgebpf` — eBPF observability at edge (v6)
- `web/` — Next.js/React GUI (app/, components/, lib/, package.json, Tailwind config, Playwright E2E tests in tests/)
- `packaging/` — Debian disk image build (Packer + debootstrap + hardening scripts)
- `docs/` — install/HA/VPN runbooks + ADRs (0001-0045)
- `tests/` — Go unit + integration tests

## Key decisions (recorded in docs/adr/)
- ADR 0001: Linux nftables data plane, direct `nft` CLI calls
- ADR 0002: Go backend, single static binary
- ADR 0003: SQLite configuration storage
- ADR 0004: In-place upgrade + mandatory config backup
- ADR 0005: Full Debian disk image via debootstrap + Packer
- ADR 0006: HA session-table (conntrack) sync for transparent failover
- ADR 0007: DNS filtering (block/allow lists + categories)
- ADR 0008: A/B firmware upgrades with rollback
- ADR 0009: SD-WAN with health-check link selection
- ADR 0010: DPDK/XDP data plane evaluation (XDP selected over DPDK)
- ADR 0011: Playwright GUI tests for E2E browser testing
- ADR 0012: ACME/Let's Encrypt certificate auto-renewal
- ADR 0013: BGP + OSPF routing
- ADR 0014: SNI-based HTTPS web filter
- ADR 0015: Full MITM SSL inspection
- ADR 0016: NetFlow v9 + IPFIX flow monitoring
- ADR 0017: Transparent HTTP proxy + WAF
- ADR 0018: nftables + XDP data plane
- ADR 0019: SQLite config schema for v3
- ADR 0020: FortiGate-style CLI + REST API
- ADR 0021: VRF / Multi-tenancy
- ADR 0022: Intrusion Prevention System (IPS)
- ADR 0023: Zero Trust Network Access (ZTNA)
- ADR 0024: Application-Aware SD-WAN
- ADR 0025: Observability (Prometheus + tracing)
- ADR 0026: GitOps config sync
- ADR 0027: AI/ML Threat Detection (isolation forest, ONNX)
- ADR 0028: API Gateway (OAuth2 + API keys, token bucket)
- ADR 0029: Load Balancer (least connections, health checks)
- ADR 0030: IoT/OT Security (Modbus, BACnet, MQTT)
- ADR 0031: Quantum-Safe Cryptography (Kyber-768, Dilithium-3)
- ADR 0032: Disaster Recovery (active-active, RPO 5min, RTO 30min)
- ADR 0033: Service Mesh (sidecar, integrate with existing PKI)
- ADR 0034: Compliance Automation (PCI-DSS/HIPAA/GDPR)
- ADR 0035: Distributed Edge Architecture
- ADR 0036: Edge Orchestration
- ADR 0037: Edge AI Inference
- ADR 0038: eBPF Observability
- ADR 0039: Per-Tenant SLA
- ADR 0040: GitOps DR
- ADR 0041: API Gateway v6
- ADR 0042: Edge Firmware
- ADR 0043: Edge Metrics
- ADR 0044: Edge Resource Limits
- ADR 0045: Edge API

## Next step
cfw v6 fully implemented (Q1-Q30). All design decisions locked and code complete.

## Glossary
See `GLOSSARY.md`.

## Next step
Pick a component to implement first (recommended: `pkg/policy` or `cmd/cfwctl`).
