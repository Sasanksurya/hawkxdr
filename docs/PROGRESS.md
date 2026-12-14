# HawkXDR — progress

## Stage 1 Foundation
- [x] 1a foundation + multi-tenant data
- [ ] 1b signed intake + event bus + workers + DLQ
- [ ] 1c OpenTelemetry + gate check

## Stages 2–10
- [ ] 2 Inline guard + detection
- [ ] 3 Incidents + alerts
- [ ] 4 MCP gateway
- [ ] 5 AI investigator + evals
- [ ] 6 Approve/execute/verify/audit
- [ ] 7 React console
- [ ] 8 Simulator + red team + CI security
- [ ] 9 Scale + reliability
- [ ] 10 Packaging + release

Post-release: integrations, README, hosted deploy, demo, interview prep

## Open after 1a
- Events partitions exist for the current month and three ahead, topped up only when
  migrations run. Schedule `ensure_events_partitions` (1b workers or 9); without it,
  inserts fail once the months run out.
- 1b: decide how the outbox relay reads across tenants under RLS.
- 1b: intake must insert into `event_keys` in the same transaction as `events`.
- 6: `hawkxdr_app` can update and delete events; decide what must be append-only for audit.
- CI workflow has not run yet (nothing pushed).
