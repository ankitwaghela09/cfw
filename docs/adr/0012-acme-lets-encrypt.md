# ADR 0012 — ACME/Let's Encrypt certificate auto-renewal (v2)

## Status
Accepted (v2)

## Context
v1 certificate store (ADR Q30) supports self-signed, imported certs, and CSR generation, but ACME/Let's Encrypt auto-renewal was deferred. Customers want automated TLS certificate provisioning and renewal for the appliance's management GUI (HTTPS on :8443) and any customer-facing services, without manual certificate purchases or expiration tracking.

## Decision
Implement an ACME v2 (RFC 8555) client in Go (`pkg/acme`) that:
- Registers an ACME account with Let's Encrypt (or any ACME CA)
- Creates orders and completes HTTP-01 challenges for domain validation
- Issues and downloads leaf certificates + full chain
- Stores certificates and private keys securely on disk (encrypted at rest)
- Auto-renews certificates 30 days before expiry (configurable)
- Exposes REST API: `POST /api/v1/certs/request`, `GET /api/v1/certs/list`, `POST /api/v1/certs/renew`, `GET /api/v1/certs/status`
- Runs a background renewal daemon that checks all managed certificates daily

## Challenge type
HTTP-01 only for v2. The appliance places challenge tokens at `/.well-known/acme-challenge/<token>` on port 80 (or a dedicated challenge port). DNS-01 is deferred to v3 (requires DNS provider API credentials).

## Storage
- Account key (EC P-256) → `/etc/cfw/acme/account.key`
- Registered account URI → `/etc/cfw/acme/account.json`
- Per-certificate: private key + full chain PEM → `/etc/cfw/acme/certs/<domain>/`
- Renewal metadata (expiry, next check) → `/etc/cfw/acme/certs/<domain>/meta.json`

## Integration
- The Go backend (cmd/cfwd) hosts the `/.well-known/acme-challenge/*` endpoint for HTTP-01 validation.
- The GUI (web/) can request certificates and view expiry status via the REST API.
- On renewal, the new cert+key are written and the HTTPS server is notified to reload (SIGHUP or API call).

## Consequences
- Positive: automated TLS with zero manual intervention, expiring certs renewed before outage, free certificates from Let's Encrypt.
- Negative: depends on Let's Encrypt rate limits (50 registrations per 3 hours per IP, 5 duplicate certs per week per domain), requires port 80 to be reachable for HTTP-01, certificates are public (not suitable for internal-only hostnames without DNS-01).
- Trade-off: Chose HTTP-01 (simplest, no DNS provider credentials needed) over DNS-01 (works for internal hostnames but requires provider API integration).

## Reversibility
Easy — removing ACME reverts to self-signed/imported certs (v1 behavior). Account keys and issued certs can be deleted from disk.
