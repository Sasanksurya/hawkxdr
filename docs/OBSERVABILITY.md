# Observability: metrics and a dashboard

An optional Compose profile adds Prometheus and Grafana, with one dashboard, **HawkXDR
overview**. It counts what the platform did and how far behind it is. It does not measure speed
or capacity, and nothing here is a benchmark. There are no alerts. Traces are separate and go to
Jaeger (README, "Tracing").

## Start and stop

`make up` does not start the profile. On a small machine, read the first warning under
[Limits](#limits) before you start it.

1. Add `GRAFANA_ADMIN_PASSWORD=` with a long random value to `deploy/.env`. This prints one:

   ```bash
   openssl rand -hex 24
   ```

2. Start it, then open <http://127.0.0.1:3000> and log in as `admin` with that password:

   ```bash
   make up && make observability-up
   ```

3. Stop it, leaving the platform running:

   ```bash
   make observability-down
   ```

Grafana does not start with an empty password or the password `admin`. It has no anonymous
access and no sign-up. It reads the password each time it starts and keeps nothing: its own
database is in memory. The dashboard and data source are files in `deploy/observability/`, and
changes made in the browser are not saved.

Prometheus keeps 7 days or 512 MB, whichever comes first, in the `prometheus-data` volume.
`make observability-down` keeps that volume.

## How the numbers get there

Each process (API, relay, workers, alerts, investigator, MCP gateway) sends its metrics over
OTLP to Prometheus every 15 seconds. There is no collector, and no process serves a metrics
page. In Compose, the address is set already.

- `OTEL_METRICS_EXPORTER=none` stops the sending. `OTEL_SDK_DISABLED=true` stops metrics and
  traces.
- With the profile stopped, each process tries at every interval, logs
  `metrics_export_unavailable` once, and carries on. What it counted meanwhile is in the totals
  it sends once Prometheus is back, but not placed at the time it happened.
- Outside Compose, set `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`. The relay also needs the same
  `ALERTS_CONSUMER_GROUP` and `INVESTIGATOR_CONSUMER_GROUP` as those consumers, if you set them.

## What is in a metric, and what is not

Every metric, label name and label value is listed in
[`core/metric_catalogue.py`](../backend/src/hawkxdr/core/metric_catalogue.py). A value that is
not listed is recorded as `other`, and the exporter drops anything the catalogue does not have.

No organization, application, user, token, URL, request content or error text is ever in a
metric. So **no panel can be split by tenant**: use the console, the database or the traces for
that. A process is known by its service name (`job`) and a random ID made at each start
(`instance`). Tests send secret-looking values through every path and look for them in the
exported bytes (`backend/tests/test_metrics.py`).

## The panels

Graphs show how much a count grew in each step of the graph, so the height of a point depends
on the time range. Read them as counts, not as rates. They can be fractions, because
Prometheus estimates the edges of each step.

### Processes

| Panel | What it shows | What it does not show |
|---|---|---|
| Processes reporting | Processes that sent metrics in the last minute, by service: 4 for the API (uvicorn workers) and 2 for the worker in Compose | That a process does its work, or is healthy. A service that is gone drops out of the panel; nothing turns red. Maintenance and audit send nothing |

### Intake and authentication

| Panel | What it shows | What it does not show |
|---|---|---|
| Signed requests by outcome | Requests to the events, guard and agent token endpoints. `accepted`, `backpressure` (the bus is too far behind), `unauthorized`, `throttled`, `too_large`, `invalid`, `unavailable`, `refused` (another refusal), `error` | Operator and console requests, unknown paths, or how long a request took |
| Events in accepted batches | Events stored now (`accepted`) or already stored (`duplicate`) | Events in refused batches, or what type any event is |
| Refused credentials and throttling | Refused API keys, agent tokens and operator tokens (`refused`), the same once an address is throttled (`throttled`), and valid operator tokens over their read or decision limit | Who tried, from where, or which key |

### Guard

| Panel | What it shows | What it does not show |
|---|---|---|
| Decisions by action | What callers were told: `allow`, `block`, `alert`. Includes the MCP gateway's checks | Which rule matched, or whether a block was right |
| Decisions by outcome and stage | `enforced`; `alert_only` or `dry_run` (a tenant mode softened a block); `bypassed` (guard switched off for the tenant); `engine_error` (the policy engine did not answer, so the fail mode decided). Also by stage: input, output, tool call | Which tenant has a mode on. A check refused before a decision is in "Signed requests", not here |

### Outbox, bus, relay and consumers

| Panel | What it shows | What it does not show |
|---|---|---|
| Outbox rows not published | Rows waiting for the relay. Counting stops at 100000 | How old the oldest row is |
| Dead letters | Messages set aside for an operator and not yet replayed or purged, for all consumers together | Which consumer gave up, or why: use the admin CLI (`EVENT_PIPELINE.md`) |
| Backlog by consumer now | Messages each consumer group has not finished: undelivered, pending or waiting to retry | Messages still in the outbox. A group that was never created reports the whole stream |
| Backlog | The same over time, with the outbox count | How long a message waits |
| Relay | Outbox rows published, failed to publish, or rejected as invalid | A row tried twice is counted twice |
| Consumer messages by outcome | Messages `processed`, and `duplicate` ones already done | Whether processing opened an incident |
| Retries, deferrals, outages and dead letters | `retry` (it failed and will run again), `deferred` (not ready yet), `outage` (held because Redis or Postgres is down), `dead_letter` | The error. It is in the logs |
| Alert delivery attempts | Attempts to Slack and webhooks: `sent`, `retry`, `permanent` | Which destination, or whether a person saw the alert |

**The relay reads the backlog, dead letters and outbox.** If the relay stops, those panels say
"No data" instead of holding an old number. "No data" there is a warning sign, not a zero.

### MCP gateway

| Panel | What it shows | What it does not show |
|---|---|---|
| Tool calls allowed and denied | Tool calls by the gateway's decision: `allowed`, or the reason for the denial (`out_of_scope`, `blocked`, `guard_blocked`, `upstream_timeout` and so on) | Which tool, server or agent: these are in the logs and the traces. Calls refused for a bad token are under authentication |
| Guard on tool arguments | What the guard answered for a call's arguments: `allow`, `block`, `alert`, `engine_error`, `bypassed`, `unavailable`, or `skipped` (the call was denied first) | The guard on tool results; those are in "Decisions by action" |

The gateway also records how long each call took
(`hawkxdr_mcp_gateway_call_duration_seconds`). No panel shows it, because the gateway has not been
load tested.

### Investigator

| Panel | What it shows | What it does not show |
|---|---|---|
| Investigations by result | Finished runs by result code: `ok`, a downgrade, a rejection, a budget or a model failure | Whether the investigator was right. `EVALS.md` measures that |
| Recommended actions | The action each run ended with | Whether a person approved it, or whether it was executed: these are in the console and the audit trail |
| Skipped, refused by budget, and tokens | Messages skipped (`disabled`, `already_done`), model calls refused by a budget, and tokens used, input and output | Cost in money, or which tenant used the budget |

## Limits

- **Warning: on a small machine, the guard may block normal requests more often while this
  profile runs.** The guard gives its policy engine 100 ms to answer. If it does not, the guard
  fails closed by default and blocks the request, harmless or not. In three gate runs on a
  machine with about 5.8 GB of memory, 1 of 48 warm-up checks missed that limit with the profile
  down, and 14 and 28 of 48 with it up.

  Stage 9b compared the two in 6 runs each (`EVALS.md`), and **did not settle it**:

  | Median (range) | Profile down | Profile up |
  |---|---|---|
  | Engine errors in 5000 checks | 68 (11 to 189) | 120 (13 to 1,080) |
  | Normal checks blocked by them | 56 (9 to 151) | 99 (12 to 862) |
  | p99, one check at a time (ms) | 77 (47 to 114) | 128 (97 to 306) |

  Engine errors were higher with the profile up in 4 of 6 rounds, which is too few to call. The p99
  of one check at a time was higher in all 6. These runs are from before a bug fix in the guard's
  OPA client, which may account for the worst one. Stop the profile when you do not need it:
  `make observability-down`.
- **Prometheus has no login.** Any user of this machine, and any container on the Compose
  network, can read the metrics and can write false ones. It is published on 127.0.0.1 only.
  Do not publish it further without a proxy that authenticates.
- **Grafana has one account and no TLS.** It is for one operator on this machine.
- **Not an audit record.** Counts can be lost: a process that is killed loses up to 15 seconds,
  and nothing is kept while Prometheus is down. The audit trail is in the database (`AUDIT.md`).
- Start-time zeros use a Prometheus feature that it calls experimental
  (`created-timestamp-zero-ingestion`). Without it, the first event of each series would not
  show.

## Memory

Compose caps Prometheus at 256 MB and Grafana at 384 MB, with no swap. Grafana's other bundled
data sources are switched off, because each runs a process of its own and together they used up
its limit.

## Alert ideas (not built)

| Idea | Watch |
|---|---|
| The consumers are falling behind | `hawkxdr_bus_backlog` or `hawkxdr_outbox_unpublished` growing for 10 minutes |
| Something was given up on | `hawkxdr_bus_dead_letters` above 0 |
| A process is gone | `hawkxdr_process_up` missing for a service, or the backlog series missing |
| Credential guessing | A jump in `hawkxdr_auth_failures_total` |
| The guard is deciding without its rules | Any `hawkxdr_guard_decisions_total` with `outcome="engine_error"` |
| Alerts are not arriving | `hawkxdr_alerts_deliveries_total` with `result="permanent"` |
| The investigator has stopped working | Budget denials, or model failures among the result codes |
