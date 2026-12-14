# HawkXDR architecture

**AI investigates, policy blocks, a human approves, the system acts and proves it worked.**

Status: ✅ exists after stage 1b · ⬜ planned (stage in brackets).

```
 AI app / agent ── SDK, signed events ✅ ─▶ API ✅ ─▶ inline guard (OPA) ⬜2 ─▶ allow / block
        │                                     │
        └── tool calls ─▶ MCP gateway ⬜4     ▼
                                   Postgres ✅ (events, outbox)
                                              │ outbox relay ⬜1c
                                              ▼
                               event bus on Redis ⬜1c ─▶ workers, DLQ ⬜1c
                                              ▼
                         detection ⬜2 ─▶ incidents ⬜3 ─▶ alerts ⬜3
                                              ▼
                          AI investigator (LangGraph) ⬜5 ── evals ⬜5
                                              ▼
              human approval ⬜6 ─▶ executor ⬜6 ─▶ verify ⬜6      console (React) ⬜7

 Across every step: audit hash chain ⬜6 · OpenTelemetry traces ⬜1d
```

## Components

| Component | State | Notes |
|---|---|---|
| `core` | ✅ | env-only settings, JSON logs with `request_id`, async engine, tenant sessions |
| `api` | ✅ | app factory, `/healthz`, `/readyz`, signed `POST /v1/events` |
| `tenants` | ✅ | organizations, applications, hashed API keys, encrypted signing secrets, `hawkxdr-admin` CLI |
| Data model | ✅ | tenant tables, monthly-partitioned `events`, `event_keys`, `outbox`, RLS |
| Compose, CI | ✅ | Postgres 16, Redis 7, migrate job, partition maintenance, API |
| Signed intake, minimal SDK | ✅ | SDK in `sdk/`: signer and `send_events()` |
| Event bus, outbox relay, workers, DLQ | ⬜ 1c | |
| OpenTelemetry | ⬜ 1d | |
| guard, detection, incidents, alerts | ⬜ 2–3 | policies live in `policies/` |
| MCP gateway, investigator, approvals, executor, audit | ⬜ 4–6 | |
| Console, simulator, red team, scale, packaging | ⬜ 7–10 | |

## Tenant isolation

Services connect as `hawkxdr_app`, which owns nothing and cannot bypass row-level security.
Each transaction sets `app.current_org_id`; without it no row is visible or writable.
`hawkxdr_owner` owns the schema and runs migrations. Forced RLS applies to it too.
The Postgres superuser only creates these two roles.

RLS protects against application bugs such as a missing filter. It does not protect against
stolen `hawkxdr_app` credentials, whose holder can set any organization ID.

## Principles

- Services are stateless; state lives in Postgres and Redis.
- Policy and approval checks fail closed.
- Event data and evidence are data, never instructions.
