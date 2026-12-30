# cfw-web — Web Management GUI

Next.js 14 + Tailwind CSS management interface for the cfw firewall appliance.

## Structure
- `app/layout.tsx` — root layout with metadata
- `app/page.tsx` — home page rendering the policy table
- `app/globals.css` — Tailwind base styles
- `components/PolicyTable.tsx` — firewall policy list (list, delete)
- `lib/api.ts` — REST API client for `cmd/cfwd` endpoints

## API contract
Talks to the `cmd/cfwd` REST API (Go daemon) at `/api/v1/*`:
- `GET /api/v1/policies` — list policies
- `POST /api/v1/policies` — create policy
- `GET /api/v1/policies/:id` — get policy
- `PUT /api/v1/policies/:id` — update policy
- `DELETE /api/v1/policies/:id` — delete policy
- `POST /api/v1/apply` — apply nftables rules

Authentication uses the `X-API-Key` header (see `cmd/cfwd` admin key).

## Next steps
- Add PolicyForm component for create/edit
- Add VPN, HA, and NAT configuration pages
- Wire up real API key authentication
- Add apply/deploy button that calls `POST /api/v1/apply`

## Dev
```
npm install
npm run dev
```
Then open `http://localhost:3000`.
