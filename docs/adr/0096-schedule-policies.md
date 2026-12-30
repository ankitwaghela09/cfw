# ADR 0096 — Schedule-Based Firewall Policies (v8)

## Status
Accepted

## Context
`pkg/policy` rules are always-active. FortiGate policies support schedules (time-based allow/block), e.g., business-hours-only rules.

## Decision
Add `pkg/schedule`: one-off and weekly-recurring time ranges, timezone-aware. `pkg/policy` rules reference a schedule ID; policy active only when now is within the schedule.

## Consequences
- Positive: Time-based policy control parity.
- Negative: Policy evaluation must check schedule on each match (small perf cost).
- Trade-off: Weekly recurrence + one-off; cron-style deferred.
