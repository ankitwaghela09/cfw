# Glossary — cfw (Custom Firewall)

Bounded context: unified firewall appliance (FortiGate-like) for SMB/mid-enterprise branch.

## Terms

**appliance**  
Dedicated 1U rackmount hardware running the cfw software stack, sold/deployed as a turnkey firewall.

**unified firewall**  
Single appliance combining packet filtering, NAT, VPN, DHCP, DNS, logging, and HA in one managed unit.

**policy / firewall rule**  
First-match, top-down rule with fields: src/dst address, service, action, log, enabled, schedule. Rules reference zones and/or interfaces.

**zone**  
Logical grouping of interfaces (e.g. LAN, WAN, DMZ) used as the primary rule-match construct.

**address object**  
Named IP/CIDR object, optionally grouped. Inline CIDRs also supported.

**service object**  
Named TCP/UDP port/protocol object, optionally grouped. Inline port/protocol also supported.

**SNAT / DNAT**  
Source NAT / destination NAT. Supported per-policy toggle plus an optional central NAT table.

**central NAT**  
Global NAT mapping table independent of individual policies, for complex many-to-many mappings.

**HA**  
High availability. Active/passive pair with VRRP VIP failover and config sync via REST API. Session-table sync deferred to V2.

**VIP**  
Virtual IP shared by the HA pair for management and traffic failover.

**VRRP / keepalived**  
Protocol/daemon used for VIP failover between HA peers.

**conntrack / connection tracking**  
Kernel connection-tracking table used by nftables to track established flows. Synced from HA master to backup (ADR 0006) for transparent failover.

**conntrack sync**  
HA v2 feature that dumps the master's conntrack table via `nft list conntrack` and restores it on the backup via `nft add element`, so active connections survive a master failover.

**DNS filtering**  
v2 feature that inspects DNS queries and blocks matches against configurable block/allow lists with category support (malware, phishing, ads). Returns NXDOMAIN or a block-page IP for blocked queries.

**blocklist / allowlist**  
DNS filtering lists: blocklist contains domain-suffix rules with actions; allowlist domains bypass all blocking.

**category list**  
Named group of domains with a severity level (low, medium, high, critical) used for DNS filtering categorization and reporting.

**A/B partitioning**  
v2 firmware upgrade strategy with two rootfs partitions (A and B). New firmware is written to the passive partition and the boot flag is flipped; automatic rollback on boot failure.

**rollback**  
A/B upgrade safety mechanism that switches the boot flag back to the previous partition when new firmware fails to boot or is rejected.

**confirm boot**  
Post-boot confirmation that the new partition started successfully; without confirmation within a timeout, automatic rollback is triggered.

**ACME / Let's Encrypt**  
Automated Certificate Management Environment (RFC 8555) client for provisioning and auto-renewing TLS certificates from Let's Encrypt or any ACME CA. Uses HTTP-01 challenges, renews 30 days before expiry, stores account keys and certs on disk.

**certificate renewal**  
Automatic process that checks certificate expiry and re-issues via ACME before the certificate expires, preventing TLS outages.

**IPsec site-to-site**  
Software-defined WAN: health-checked multi-link failover and load balancing across WAN uplinks. Supports best_latency, least_loss, round_robin, and primary_backup selection strategies.

**link health check**  
Periodic probe (ping, TCP, or HTTP) that determines whether a WAN link is up, degraded, or down. Failed probes increment a failure counter; exceeding the threshold marks the link down.

**link selection strategy**  
Algorithm for choosing among healthy WAN links: best_latency (lowest RTT), least_loss (lowest packet loss), round_robin (weighted rotation), or primary_backup (highest weight first).

**Playwright / E2E tests**  
Browser-based end-to-end tests for the cfw web GUI using Playwright. Tests run in Chromium, Firefox, and WebKit against a running Next.js dev server and backend API, verifying policy CRUD, authentication, and dialog flows from a user's perspective.

**Page Object Model**  
Test design pattern used in cfw E2E tests where page classes (in `web/tests/pages/`) encapsulate selectors and interactions, keeping test specifications (in `web/tests/e2e/`) declarative and maintainable.

**XDP / eBPF**  
eXpress Data Path - Linux kernel feature that runs eBPF programs at the NIC driver level before sk_buff allocation, enabling ~24-100+ Mpps packet processing per core. Used as a fast-path supplement to nftables (ADR 0010).

**DPDK**  
Data Plane Development Kit - userspace kernel-bypass packet processing framework (~43-148 Mpps) but requires hugepages, dedicated cores, and custom drivers. Evaluated and rejected for v2 due to operational invasiveness.

**fast path / slow path**  
XDP handles simple drop/allow rules at driver level (fast path); nftables handles complex stateful rules (NAT, conntrack, VPN, logging) in the kernel (slow path).

**IPsec site-to-site**  
Site-to-site VPN tunnel using strongSwan/libreswan, IKEv1/IKEv2, PSK or certificate auth, configurable DH groups and lifetimes.

**WireGuard**  
Remote-access VPN for client devices.

**nftables**  
Linux kernel packet-filtering framework used as the data plane. Rules rendered via direct `nft` CLI calls from the Go backend.

**first-match**  
Rule evaluation stops at the first matching policy (top-down order), FortiGate-compatible semantics.

**split-horizon DNS**  
Forwarding resolver that returns different answers based on the querying zone/interface. DNS filtering deferred to V2.

**API key**  
Long-lived credential for REST API access, with per-key rate limits.

**session token**  
Short-lived credential obtained after admin login (local or RADIUS/LDAP/AD), alternative to API keys.

**disk image**  
Turnkey Debian-based firmware image built with debootstrap + Packer, shipped as the appliance install medium.

**BGP**  
Border Gateway Protocol - inter-domain routing protocol for ISP peering and enterprise multi-homing.

**OSPF**  
Open Shortest Path First - intra-domain link-state routing protocol for enterprise internal routing.

**SNI**  
Server Name Indication - TLS extension revealing the hostname being contacted, used for HTTPS filtering without decryption.

**URL category**  
Classification of a domain (malware, phishing, social media, etc.) used for web filter decisions.

**App-ID**  
Application identification - signature-based classification of application traffic (Skype, BitTorrent, etc.) beyond port/protocol.

**SSL inspection**  
Decrypt/re-encrypt TLS traffic (MITM) with a custom CA to inspect encrypted content for threats.

**CA**  
Certificate Authority - issues SSL inspection certificates; can be self-generated or imported enterprise CA.

**NetFlow v9**  
Cisco flow export protocol version 9 - template-based flow record export.

**IPFIX**  
IP Flow Information Export - IETF standard flow protocol (RFC 7011), successor to NetFlow v9.

**WAF**  
Web Application Firewall - inspects HTTP traffic for OWASP Top 10 and custom rule violations.

**Transparent proxy**  
Proxy that intercepts traffic without client configuration (via nftables redirect/WCCP/PBR).

**BGP community**  
32-bit tag attached to BGP routes for policy-based routing decisions.

**Route redistribution**  
Importing routes from one routing protocol (BGP, OSPF, static) into another.

**ABR**  
Area Border Router - OSPF router connecting multiple OSPF areas.

**ECH**  
Encrypted Client Hello - TLS extension that hides SNI, limiting SNI-based filtering effectiveness.

**MITM**  
Man-in-the-middle - SSL inspection architecture where the appliance terminates and re-encrypts TLS.

**Antivirus**  
Virus detection using signature-based scanning (ClamAV) and custom signatures.

**DLP**  
Data Leak Prevention - inspection of outbound traffic to prevent sensitive data exfiltration.

**Anti-Spam**  
Email spam filtering using RBL (Real-time Blackhole List) and Bayesian filtering.

**Bot Detection**  
Detection of automated traffic (credential stuffing, scraping, DDoS bots) using behavioral analysis and IP reputation.

**QoS**  
Quality of Service - traffic shaping and bandwidth management per user/application/zone.

**Packet Capture**  
Packet capture (pcap) using BPF (Berkeley Packet Filter) expressions for troubleshooting.

**LDAP/AD**  
Lightweight Directory Access Protocol / Active Directory - directory service for user identity and group management.

**PKI**  
Public Key Infrastructure - certificate authority operations: certificate issuance, revocation (CRL/OCSP).

**SLA**  
Service Level Agreement - guaranteed service levels per tenant (uptime, throughput, packet loss, latency).

**Zero Trust**  
Security model where trust is never assumed and must be continuously verified (identity + device posture).

**XDP**  
eXpress Data Path - Linux kernel feature for high-performance packet processing at the network driver level.

**SASE**  
Secure Access Service Edge - convergence of networking and security functions delivered as a cloud service.

**WAF**  
Web Application Firewall - protects web applications from attacks (SQL injection, XSS, etc.).

**Edge Node**  
Lightweight Go-based cfw appliance deployed at edge locations, managed by central orchestrator via mTLS.

**Edge Orchestrator**  
Central cfw instance that manages edge nodes, pushes config/firmware, and aggregates metrics.

**Zero-Touch Provisioning**  
Edge nodes auto-register with orchestrator on first boot using device certificate.

**Diskless PXE Boot**  
Edge nodes boot from network via PXE, no local storage required.

**Star Topology**  
Edge nodes communicate only with orchestrator, not directly with each other.

**Edge AI Inference**  
AI/ML threat detection running locally on edge nodes using ONNX models synced from orchestrator.

**eBPF Observability**  
Kernel-level packet tracing at edge nodes, exported via OpenTelemetry to Jaeger/Zipkin.

**Per-Tenant SLA**  
Service level agreements per tenant with uptime, throughput, packet loss, latency metrics and billing.

**Active-Active DR**  
Disaster recovery with multiple sites simultaneously active, automatic failover and failback.

**PXE Boot**  
Preboot Execution Environment - network boot protocol for diskless edge nodes.


**VRF**  
Virtual Routing and Forwarding - multiple isolated routing table instances on a single appliance, enabling multi-tenancy.

**Route leaking**  
Controlled route advertisement between VRFs for shared services (DNS, NTP, internet egress).

**IPS**  
Intrusion Prevention System - signature-based deep packet inspection that drops or alerts on known exploit patterns.

**Aho-Corasick**  
String matching algorithm used for efficient multi-pattern IPS rule evaluation.

**Suricata**  
Open-source IDS/IPS engine; cfw v4 is compatible with Suricata rule format.

**ZTNA**  
Zero Trust Network Access - identity-based access control where trust is established per-session via identity (OIDC) and device posture (mTLS), not network location.

**OIDC**  
OpenID Connect - authentication layer on top of OAuth 2.0, used for ZTNA user authentication.

**mTLS**  
Mutual TLS - both client and server present certificates, used for device identity in ZTNA.

**JWT**  
JSON Web Token - stateless, signed access token used in ZTNA with short expiry.

**SD-WAN application-aware**  
Path selection based on application type (DSCP-marked) rather than just destination prefix.

**DSCP**  
Differentiated Services Code Point - IP header field used to mark traffic class for QoS and SD-WAN link selection.

**Prometheus**  
Open-source monitoring system; cfw v4 exposes `cfw_*` metrics via HTTP endpoint.

**IPFIX**  
IP Flow Information Export - flow telemetry protocol (see ADR 0016).

**GitOps**  
Operational model where Git is the source of truth for configuration; cfw v4 syncs from Git repo and drifts are detected/remediated.

**age / sops**  
File encryption tools used to encrypt secrets in GitOps config so secrets never appear in plaintext in Git.

**AI/ML threat detection**  
Machine learning-based anomaly detection using isolation forest models running on-device via XDP.

**ONNX**  
Open Neural Network Exchange - open format for representing machine learning models.

**API Gateway**  
Full API management layer with rate limiting, OAuth2/OIDC auth, request transformation, and versioning.

**Load Balancer**  
Layer 7 load balancing with least-connections scheduling, health checks, SSL termination, and connection draining.

**IoT/OT Security**  
Protocol-specific inspection for industrial networks (Modbus TCP, BACnet/IP, MQTT) with passive device fingerprinting.

**Post-quantum cryptography**  
Cryptographic algorithms resistant to quantum computer attacks (CRYSTALS-Kyber, Dilithium).

**Disaster Recovery**  
Geographic high availability with automated failover, RPO/RTO targets, and cross-site config replication.

**Service Mesh**  
Service-to-service security with sidecar proxies, mTLS, and service identity within Kubernetes clusters.

**Compliance Automation**  
Continuous PCI-DSS/HIPAA/GDPR auditing with automated remediation and evidence collection.


**VRF**  
Virtual Routing and Forwarding - multiple isolated routing table instances on a single appliance, enabling multi-tenancy.

**Route leaking**  
Controlled route advertisement between VRFs for shared services (DNS, NTP, internet egress).

**IPS**  
Intrusion Prevention System - signature-based deep packet inspection that drops or alerts on known exploit patterns.

**Aho-Corasick**  
String matching algorithm used for efficient multi-pattern IPS rule evaluation.

**Suricata**  
Open-source IDS/IPS engine; cfw v4 is compatible with Suricata rule format.

**ZTNA**  
Zero Trust Network Access - identity-based access control where trust is established per-session via identity (OIDC) and device posture (mTLS), not network location.

**OIDC**  
OpenID Connect - authentication layer on top of OAuth 2.0, used for ZTNA user authentication.

**mTLS**  
Mutual TLS - both client and server present certificates, used for device identity in ZTNA.

**JWT**  
JSON Web Token - stateless, signed access token used in ZTNA with short expiry.

**SD-WAN application-aware**  
Path selection based on application type (DSCP-marked) rather than just destination prefix.

**DSCP**  
Differentiated Services Code Point - IP header field used to mark traffic class for QoS and SD-WAN link selection.

**Prometheus**  
Open-source monitoring system; cfw v4 exposes `cfw_*` metrics via HTTP endpoint.

**IPFIX**  
IP Flow Information Export - flow telemetry protocol (see ADR 0016).

**GitOps**  
Operational model where Git is the source of truth for configuration; cfw v4 syncs from Git repo and drifts are detected/remediated.

**age / sops**  
File encryption tools used to encrypt secrets in GitOps config so secrets never appear in plaintext in Git.

