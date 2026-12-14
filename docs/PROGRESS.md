# HawkXDR — progress

## Stage 1 Foundation
- [x] 1a foundation + multi-tenant data
- [x] 1b signed intake (signing secrets, `POST /v1/events`, partition maintenance, minimal SDK)
- [ ] 1c event bus + outbox relay + workers + DLQ
- [ ] 1d OpenTelemetry + gate check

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

## Open after 1b
- 1c: decide how the outbox relay reads across tenants under RLS. Until it exists,
  `outbox` only grows.
- Intake has no rate limit; unauthenticated requests with a well-formed key reach Postgres.
- Master-key rotation: the version is stored, but the server holds one key at a time.
  Rotating needs a keyring of old keys and a re-encrypt command.
- The `maintenance` service holds owner credentials; replace with a CronJob (9).
- A proxy that rewrites the URL path breaks signatures (9/10).
- 6: `hawkxdr_app` can update and delete events; decide what must be append-only for audit.
- CI workflow has not run yet (nothing pushed).
