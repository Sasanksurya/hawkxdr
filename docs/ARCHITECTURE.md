# HawkXDR architecture

**AI investigates, policy blocks, a human approves, the system acts and proves it worked.**

Status: ✅ exists after stage 1d · ⬜ planned (stage in brackets).

```
 AI app / agent ── SDK, signed events ✅ ─▶ API ✅ ─▶ inline guard (OPA) ⬜2 ─▶ allow / block
        │                                     │
        └── tool calls ─▶ MCP gateway ⬜4     ▼
                                   Postgres ✅ (events, outbox)
                                              │ outbox relay ✅
                                              ▼
                               event bus on Redis ✅ ─▶ workers, DLQ ✅
                                              ▼
                         detection ✅ ─▶ incidents ✅ ─▶ alerts ✅ (Slack, webhook)
                                              ▼
                          AI investigator (LangGraph) ⬜5 ── evals ⬜5
                                              ▼
              human approval ⬜6 ─▶ executor ⬜6 ─▶ verify ⬜6      console (React) ⬜7

 Across every step: audit hash chain ⬜6 · OpenTelemetry traces ✅
```

## Components

| Component | State | Notes |
|---|---|---|
| `core` | ✅ | env-only settings, JSON logs with `request_id` and trace IDs, async engine, tenant sessions, backoff |
| `api` | ✅ | app factory, `/healthz`, `/readyz`, signed `POST /v1/events` |
| `tenants` | ✅ | organizations, applications, hashed API keys, encrypted signing secrets, `hawkxdr-admin` CLI |
| Data model | ✅ | tenant tables, monthly-partitioned `events`, `event_keys`, `outbox`, `event_processing`, RLS |
| Compose, CI | ✅ | Postgres 16, Redis 7, Jaeger, migrate job, partition maintenance, API, relay, 2 workers |
| Signed intake, minimal SDK | ✅ | SDK in `sdk/`: signer and `send_events()` |
| `event_bus` | ✅ | `EventBus` interface, Redis Streams, outbox relay (`hawkxdr-relay`), backpressure |
| `workers` | ✅ | `hawkxdr-worker`: handler registry, retries, dead letters, pause during outages, correlation |
| OpenTelemetry | ✅ | `core/tracing.py`: OTLP export, redaction, trace context through outbox and bus |
| Gate check | ✅ | `make gate` (`deploy/gate.py`) against the running stack |
| `guard`, detection rules | ✅ | inline check, policies in `policies/` |
| `incidents` | ✅ | correlation rule plugins, statuses, `hawkxdr-admin incidents-*` |
| evidence | ✅ | masked evidence (3b) |
| `alerts` | ✅ | `hawkxdr-alerts`: Slack and signed webhooks per tenant, SSRF guard, delivery records, `docs/ALERTS.md` |
| MCP gateway, investigator, approvals, executor, audit | ⬜ 4–6 | |
| Console, simulator, red team, scale, packaging | ⬜ 7–10 | |

## Tenant isolation

Services connect as `hawkxdr_app`, which owns nothing and cannot bypass row-level security.
Each transaction sets `app.current_org_id`; without it no row is visible or writable.
`hawkxdr_owner` owns the schema and runs migrations. Forced RLS applies to it too.
The Postgres superuser only creates these two roles.

RLS protects against application bugs such as a missing filter. It does not protect against
stolen `hawkxdr_app` credentials, whose holder can set any organization ID.

## Delivery

Delivery is at least once. The relay may publish a message twice and a worker may receive it
again; the `event_processing` key makes a handler's database writes happen once. Anything a
handler does outside its transaction must tolerate repetition.

`hawkxdr_relay` is the one cross-tenant role: it reads `outbox`, marks rows published and
deletes published ones, and has no access to any other table.

The one other exception to isolation is a number: `unpublished_outbox_count()` runs as
`hawkxdr_owner`, which may read unpublished outbox rows, and tells the API how many there are.

## Incidents

The worker correlates each event and guard decision in the transaction that records it as
processed. Rules are modules in `hawkxdr.incidents.rules`. An incident holds references to its
items, never their content. Opening or escalating one writes an `incidents.events` message to
the outbox in the same transaction.

## Failures

A handler or data error counts towards a message's attempt limit and ends in the dead-letter
queue. A Postgres or Redis outage does not: the worker pauses, keeps its pending messages and
resumes when both answer. Intake returns 503 when the bus backlog or the unpublished outbox is
over its limit.

## Tracing

```
POST /v1/events (API)                      one trace per request
 ├─ SQL, Redis
 └─ events.publish (relay)    ◀─link─  relay.publish_batch (its own trace, with the XADDs)
     └─ events.process (worker)
         └─ SQL, XACK
```

`traceparent` travels in the outbox payload and the bus envelope. Context sent by clients is
ignored. An exporter drops every attribute not on an allowlist, all span events and all error
text before anything leaves the process.

## Principles

- Services are stateless; state lives in Postgres and Redis.
- Policy and approval checks fail closed.
- Event data and evidence are data, never instructions.
