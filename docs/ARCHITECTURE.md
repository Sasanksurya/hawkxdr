# HawkXDR architecture

**AI investigates, policy blocks, a human approves, the system acts and proves it worked.**

Everything on this page is built, except what is under [Future work](#future-work).

```
 AI app ── signed events, guard checks (SDK) ──▶ API ◀── operator console (nginx, React)
 AI agent ── tool calls ──▶ MCP gateway ──▶ approved upstream MCP servers
                                │
   API and gateway ── inline guard ──▶ OPA (policies/) ──▶ allow / alert / block
                                │
                                ▼
   Postgres: events, guard decisions, gateway denials, and an outbox row in the same transaction
                                │ outbox relay
                                ▼
   Redis Streams ──▶ workers ──▶ incidents, masked evidence      (failures: dead-letter queue)
                         │ incidents go back through the outbox
                         ├──▶ alerts (Slack, signed webhook)
                         └──▶ AI investigator (LangGraph) ──▶ proposed action
                                                                 │
   human approves (console or CLI) ──▶ executor ──▶ verify ──▶ alert if it failed
                         │
                         └── every decision and execution: a hash-chained audit log
```

## Services

One image, `backend/Dockerfile`, runs every backend service. The console has its own.
`deploy/docker-compose.yml` starts them.

| Service | Runs | Job |
|---|---|---|
| `api` | `hawkxdr.api`, 4 processes | intake, guard checks, agent tokens, the operator API, execution |
| `mcp-gateway` | `hawkxdr-mcp-gateway` | checks and forwards agents' tool calls |
| `relay` | `hawkxdr-relay` | publishes outbox rows to Redis, deletes published ones |
| `worker` (2) | `hawkxdr-worker` | event handlers, correlation, evidence |
| `alerts` | `hawkxdr-alerts` | one alert per incident and destination, and one per rise in severity |
| `investigator` | `hawkxdr-investigator` | investigates incidents of organizations that switched it on |
| `audit` | `hawkxdr-admin audit-anchor` | writes the head of each audit chain to its log |
| `maintenance`, `migrate` | `hawkxdr-admin`, `alembic` | monthly partitions, the schema |
| `retention` | `hawkxdr-admin retention-run` | deletes old data; only when someone runs it |
| `console` | nginx | static files, and a proxy for the operator API only |
| `postgres`, `redis`, `opa`, `jaeger` | official images | state; bus, nonces and counters; policy; traces |
| `prometheus`, `grafana` | official images | optional profile, `make observability-up` |

## Code

| Package in `backend/src/hawkxdr/` | What it does | More |
|---|---|---|
| `core` | settings from the environment, database sessions, encryption, logs, traces, metrics | [OBSERVABILITY](OBSERVABILITY.md) |
| `api` | the HTTP endpoints, request signatures, throttles | |
| `tenants` | organizations, applications, keys, guard settings, the `hawkxdr-admin` CLI | |
| `guard` | the check itself: OPA client, tenant modes, stored decisions | [policies/](../policies) |
| `event_bus`, `workers` | outbox relay, Redis Streams, retries, dead letters | |
| `incidents` | the correlation rules, masking, evidence | |
| `alerts` | destinations, signing, protection against server-side request forgery | [ALERTS](ALERTS.md) |
| `mcp_gateway` | tool registry, pins, agent tokens, the gateway | [MCP_GATEWAY](MCP_GATEWAY.md) |
| `investigator` | the graph, model providers, budgets, the closed action list | [INVESTIGATOR](INVESTIGATOR.md) |
| `approvals`, `executor` | operators, approval tokens, execution, verification | [APPROVALS](APPROVALS.md) |
| `audit` | the hash chain, its check, anchors | [AUDIT](AUDIT.md) |
| `retention` | what may be deleted, and when | [RETENTION](RETENTION.md) |

Outside the backend: `sdk/` (Python client), `policies/` (OPA rules), `console/`
([CONSOLE](CONSOLE.md)), `simulator/` ([REDTEAM](REDTEAM.md)), `evals/` ([EVALS](EVALS.md)) and
`security/` ([SECURITY_SCANNING](SECURITY_SCANNING.md)).

## Tenant isolation

Services connect as `hawkxdr_app`, which owns nothing and cannot bypass row-level security.
Each transaction sets `app.current_org_id`; without it no tenant's row is visible or writable.
`hawkxdr_owner` owns the schema and runs migrations. Forced RLS applies to it too.
The Postgres superuser only creates the roles.

Three more roles see past one tenant, each for one job:

| Role | What it can do |
|---|---|
| `hawkxdr_relay` | reads `outbox`, marks rows published and deletes published ones; no other table |
| `hawkxdr_audit` | reads the audit chain and the records it covers; writes nothing |
| `hawkxdr_retention` | lists organization IDs, then deletes one organization at a time, never under the minimum ages the database enforces |

Two numbers are shared as well. `unpublished_outbox_count()` runs as `hawkxdr_owner` and tells the
API how many outbox rows wait. `investigator_global_usage` holds the token total for all
organizations together. Neither names a tenant.

RLS protects against application bugs such as a missing filter. It does not protect against
stolen `hawkxdr_app` credentials, whose holder can set any organization ID.

## Delivery

Delivery is at least once. The relay may publish a message twice and a worker may receive it
again; the `event_processing` key makes a handler's database writes happen once. Anything a
handler does outside its transaction must tolerate repetition.

Workers, alerts and the investigator are separate consumer groups on the same stream, so each sees
every message and one being slow does not hold up the others.

## Guard

The API and the gateway ask OPA with a limit of 100 ms. When it does not answer in time, the
organization's fail mode decides, and that is closed unless changed. Every check is stored, as a
decision with the content's hash and length, never the content. The tenant's modes are cached for 5
seconds.

## Incidents

The worker correlates each event, guard decision and gateway denial in the transaction that
records it as processed. Rules are modules in `hawkxdr.incidents.rules`. An incident holds
references to its items, never their content. Opening or escalating one writes an
`incidents.events` message to the outbox in the same transaction. A worker that receives that
message stores masked evidence for the incident.

## From incident to action

1. The investigator builds a context from masked evidence and asks the model for a report. The
   model picks one action from a closed list. Code derives the target and refuses an action that
   does not fit; anything that goes wrong becomes `escalate_to_human`.
2. An approver reads it and approves. That issues a single-use token for one investigation, one
   action and one target.
3. The executor checks the operator, the token and that nothing changed since. It then consumes
   the approval, acts and records it, in one transaction.
4. After the commit it checks at the enforcement point that the action holds, and alerts if not.

There is no undo.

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
text before anything leaves the process. Metrics have their own list of allowed names and labels,
with no tenant data ([OBSERVABILITY](OBSERVABILITY.md)).

## Principles

- Services are stateless; state lives in Postgres and Redis.
- Policy and approval checks fail closed. The guard can be set to fail open, per organization.
- Event data and evidence are data, never instructions.

## Limits

- **One Postgres and one Redis**, with no replication and no backup beyond their volumes. One
  master key, which cannot be rotated.
- **No TLS, and no password on Redis.** Only the API, console, gateway and Jaeger (and Prometheus
  and Grafana, if started) are published, on 127.0.0.1. Any container on the Compose network can
  reach Redis.
- **Jaeger and Prometheus have no login.** Jaeger keeps traces in memory and loses them on restart.
- **The guard's target of 50 ms at p99 is not met** ([EVALS](EVALS.md)).
- The stack has been run on one machine only, with Docker Compose. It is not deployed.

The [threat model](THREAT_MODEL.md) and [PROGRESS](PROGRESS.md) have the full lists.

## Future work

None of this is built.

- **PgBouncer** in the Compose stack.
- **A chaos test:** stopping services under load.
- **Kubernetes** manifests, with a CronJob in place of the `maintenance` service.
- **Guard speed, fixes 2 to 5** of the causes found in stage 9b (fix 1, the OPA client, is built):
  - 2: a listening socket for each API process, so connections spread more evenly.
  - 3: `gc.freeze()` after startup, against long garbage collection pauses.
  - 4: testing only database connections that were idle, not every one twice.
  - 5: CPU priority for the guard over the workers. **Not approved:** it delays detection.
