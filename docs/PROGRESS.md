# HawkXDR — progress

## Stage 1 Foundation
- [x] 1a foundation + multi-tenant data
- [x] 1b signed intake (signing secrets, `POST /v1/events`, partition maintenance, minimal SDK)
- [x] 1c event bus + outbox relay + workers + DLQ (and intake backpressure)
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

## Open after 1c
- A dependency outage longer than the retry window (4 to 8 minutes by default) dead-letters
  the messages in flight, and `dlq-replay` takes one ID at a time. Consider pausing
  consumption while Postgres is unreachable, or replay-all.
- A message that crashes its worker every time is taken over up to 14 times, at least a
  minute apart, before it is dead-lettered.
- Backpressure measures the bus only. While the relay is stopped, `outbox` grows and intake
  still accepts.
- One Redis holds nonces and the bus, without replication. `appendfsync always` costs
  throughput; revisit with load tests (9).
- No metrics or alert on backlog or dead-letter count (1d, 9).
- `event_processing` is never pruned (9, with event retention).
- Intake has no rate limit; unauthenticated requests with a well-formed key reach Postgres.
- Master-key rotation: the version is stored, but the server holds one key at a time.
  Rotating needs a keyring of old keys and a re-encrypt command.
- The `maintenance` service holds owner credentials; replace with a CronJob (9).
- A proxy that rewrites the URL path breaks signatures (9/10).
- 6: `hawkxdr_app` can update and delete events; decide what must be append-only for audit.
- CI workflow result for this branch is unknown (not pushed).
