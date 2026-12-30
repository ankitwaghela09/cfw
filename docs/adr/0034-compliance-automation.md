# ADR 0034 — Compliance Automation (v5)

## Status
Accepted

## Context
v5 adds automated compliance auditing. Options: PCI-DSS only, HIPAA only, GDPR only, or all three.

## Decision
All three frameworks (PCI-DSS, HIPAA, GDPR). Automated remediation with approval workflow. Export evidence to SIEM/S3. 1-year retention. All three report formats (PDF, JSON, HTML), scheduled + on-demand.

## Consequences
- Positive: Continuous compliance, automated evidence collection, reduces audit preparation effort.
- Negative: Automated remediation can cause unintended changes, requires careful approval workflows.
- Trade-off: Chose all three frameworks over single for maximum market coverage.
