# ADR 0077 — Sandboxing / File Detonation (v7)

## Status
Accepted

## Context
v7 adds antivirus scanning. v7 adds sandboxing for unknown file detonation.

## Decision
Lightweight sandbox for unknown file analysis using containerized execution environment.

## Consequences
- Positive: Detect unknown malware, analyze behavior
- Negative: Resource intensive, requires isolation
- Trade-off: Chose lightweight sandbox over full VM-based sandboxing
