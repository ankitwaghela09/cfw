# cfw Packaging — Turnkey Firewall Appliance Image

Builds a bootable Debian 12 disk image (QCOW2) for the cfw firewall appliance:
1U rackmount, 8× GbE + 2× SFP+ ports, turnkey firewall.

## Build host requirements (Linux)
- Packer >= 1.9
- QEMU/KVM with kvm accelerator
- zerofree

## Build
```bash
cd packaging/packer

# Initialize Packer plugins
packer init .

# Build the disk image (output: cfw-appliance-debian-12-qemu-<timestamp>.qcow2.gz)
packer build cfw-appliance.pkr.hcl
```

## Image contents
- Debian 12 (bookworm) minimal base
- nftables (data plane, ADR 0001)
- keepalived (HA active/passive VIP failover, ADR Q15)
- strongSwan (IPsec site-to-site, Q17)
- WireGuard tools (remote access VPN, Q17)
- AppArmor enforced, unattended-upgrades (hardening, Q38)
- cfwd + cfwctl Go binaries at /opt/cfw/bin (ADR 0002)
- systemd service `cfwd` (REST API on :8443, X-API-Key auth)
- Default zones: LAN:eth0, WAN:eth1 (Q8: 8× RJ45 GbE + 2× SFP+)

## Default credentials
- `cfwadmin` / `cfwadmin` (SSH key auth required after first boot)
- API key: `admin` (change on first boot)

## Hardware target (Q14 BOM)
Intel Xeon D / Core i3–i5, 8–16 GB RAM, 120–240 GB SSD,
Intel I350/I210 GbE + X520/X710 10 GbE SFP+

## Related ADRs
- ADR 0001: Linux nftables data plane
- ADR 0002: Go backend, single static binary
- ADR 0003: SQLite configuration storage
- ADR 0004: In-place upgrade + mandatory config backup
- ADR 0005: Full Debian disk image via debootstrap + Packer
