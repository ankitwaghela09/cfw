# ADR 0011 — Playwright GUI tests (v2)

## Status
Accepted (v2)

## Context
The cfw web management GUI (Next.js 14 + Tailwind CSS) has no automated end-to-end tests. Manual verification of policy CRUD, VPN/HA configuration, and apply flows is error-prone and slow. As the GUI grows (v2 adds DNS filtering, SD-WAN, A/B upgrade pages), manual regression testing becomes unsustainable.

## Decision
Adopt Playwright for end-to-end GUI testing:
- Tests run against a real browser (Chromium, Firefox, WebKit) against a running Next.js dev server or production build
- Page Object Model for reusable UI interactions (policy table, forms, modals)
- Tests stored in `web/tests/e2e/` with `playwright.config.ts` at `web/`
- CI runs tests on every PR via GitHub Actions (already configured for the Go backend)
- Test users and fixtures use the default `admin` API key; tests disable/apply rules against a test backend instance

## Consequences
- Positive: catches regressions before release, documents expected GUI behavior, enables confident refactoring of the Next.js frontend.
- Negative: adds Node.js/Playwright dependency to CI, tests are slower than unit tests, browser tests can be flaky if selectors are fragile.
- Trade-off: Chose Playwright over Cypress due to better multi-browser support, auto-waiting (reduces flakiness), and stronger TypeScript integration. Chose E2E over pure unit tests because the GUI's value is in user flows, not isolated components.

## Reversibility
Easy — removing Playwright deletes `web/tests/e2e/` and `web/playwright.config.ts` with no impact on the Go backend or GUI runtime.
