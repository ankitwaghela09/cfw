# ADR 0010 — DPDK/XDP data plane evaluation (v2)

## Status
Accepted (v2)

## Context
v1 uses kernel nftables as the data plane (ADR 0001), which delivers ~1.8-4.8 Mpps (~2-5 Gbps) depending on rule complexity and conntrack state. For the 1-10 Gbps SMB/mid-enterprise target, nftables is adequate at 1 Gbps but may become a bottleneck at 10 Gbps with complex rulesets. We evaluated two kernel-bypass alternatives: DPDK and XDP/eBPF.

## Options considered

### Option A: Stay with kernel nftables (v1)
- **Pros**: Simplest, works with standard NIC drivers, integrates with conntrack/NAT/VPN, no special hardware requirements, easy to debug with standard tools.
- **Cons**: ~1.8-4.8 Mpps ceiling; 10 Gbps line rate (14.88 Mpps for 64-byte packets) not reachable with complex rules.

### Option B: DPDK (userspace, kernel bypass)
- **Pros**: Highest raw throughput (~43.5 Mpps single core, up to 148.8 Mpps multi-core on 100G), zero-copy, pre-allocated memory via hugepages.
- **Cons**: Highly invasive — requires hugepages, dedicated isolated cores (busy polling), vfio-pci/NIC driver replacement, cannot share cores with GUI/HA/control plane, complex build/deploy, hard to debug.
- **Verdict**: Rejected for v2. The invasiveness and operational complexity outweigh the performance benefit for a turnkey appliance that also runs a GUI, HA, VPN, and syslog.

### Option C: XDP/eBPF (kernel, driver-level hook)
- **Pros**: ~24 Mpps single core (XDP paper), up to ~100 Mpps multi-core; runs in kernel at the driver level before sk_buff allocation; works with standard Linux NIC drivers (no driver replacement); can coexist with nftables for complex rules; CGo bindings via libbpf available for Go.
- **Cons**: Requires kernel 4.18+ with XDP support, eBPF verifier constraints on program complexity, CGo/cgo dependency for Go, more complex than pure nftables but less than DPDK.
- **Verdict**: Selected for v2 evaluation. Near-DPDK performance with far lower operational complexity, and can be incrementally adopted (XDP for simple drop/forward rules, nftables for NAT/VPN/complex stateful rules).

## Decision
Evaluate XDP as a supplement to (not replacement for) nftables:
- **XDP fast path**: Simple drop/allow rules, rate limiting, and do-not-track rules processed at the driver level before the kernel network stack.
- **nftables slow path**: Complex stateful rules (NAT, conntrack, VPN, logging) handled by the existing nftables data plane.
- Packets not matching XDP fast-path rules fall through to nftables.

## Consequences
- Positive: potential 5-10x packet processing performance for simple rules; 10 Gbps line rate achievable for drop/forward workloads.
- Negative: CGo dependency (libbpf), eBPF verifier limits on program size/complexity, requires kernel 4.18+, two data planes to maintain.
- Trade-off: Chose XDP over DPDK for operational simplicity and kernel integration, accepting the need to maintain two data planes.

## Reversibility
Moderate — removing XDP reverts to pure nftables (v1 behavior). XDP programs can be detached without reboot.
