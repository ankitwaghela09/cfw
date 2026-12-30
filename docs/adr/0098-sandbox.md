# ADR 0098 — Sandbox Integration (v8/P1)

## Status
Accepted

## Context
v8 P1 adds advanced threat prevention. `pkg/antivirus` and `pkg/dlp` scan files but have no sandbox integration for unknown/suspicious file analysis with verdict feedback.

## Decision
Add `pkg/sandbox`: a sandbox analysis manager with file submission (sha256 hashing, magic-byte file-type detection: PE/ELF/PDF/Office/script/other), analysis jobs (pending/running/completed/failed), verdicts (clean/malicious/suspicious/unknown) with risk scores, analysis policies (file-type + size matching, action on verdict), job completion/failure, and malicious-verdict lookup for integration with antivirus/DLP. Real sandbox backend integration (file upload to external sandbox, report retrieval) deferred to a follow-up.

## Consequences
- Positive: File analysis pipeline; verdict-driven policy action; hash-based deduplication; extensible to external sandbox backends.
- Negative: Analysis is policy-driven (immediate verdict) rather than actual sandbox execution in v8.
- Trade-off: Content is hashed for dedup but not stored; real file storage deferred.
