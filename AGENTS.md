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
- `web/` — Next.js/React GUI (app/, components/, lib/, package.json, Tailwind config, Playwright E2E tests in tests/)
- `packaging/` — Debian disk image build (Packer + debootstrap + hardening scripts)
- `docs/` — install/HA/VPN runbooks + ADRs (0001-0026)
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

## Next step
cfw v4 fully implemented (Q1-Q30). All design decisions locked and code complete.

## Glossary
See `GLOSSARY.md`.

## Next step
Pick a component to implement first (recommended: `pkg/policy` or `cmd/cfwctl`).
