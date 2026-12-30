# ADR 0002 — Go backend for CLI and REST API

## Status
Accepted

## Context
The management backend needs to render nftables rules, serve a REST API, run the CLI, and participate in HA config sync (Q10: Next.js GUI + REST API; Q16: direct `nft` calls). Options were Python/FastAPI or Go.

## Decision
Implement the backend in Go as a single static binary (cfwd) plus a CLI (cfwctl).

## Consequences
- Positive: single static deployment on the Debian appliance, strong concurrency for HA/VPN packet-path code, easy ops story.
- Negative: smaller local hiring/ops pool than Python if that ever matters; a switch back to Python would mean rewriting the backend (moderately hard to reverse).

## Trade-off
Chose deployment simplicity and concurrency over Python's larger ecosystem, matching the appliance's turnkey model.
