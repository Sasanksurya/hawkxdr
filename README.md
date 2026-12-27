# HawkXDR

Open-source, multi-tenant security platform for AI apps and AI agents.
**AI investigates, policy blocks, a human approves, the system acts and proves it worked.**

Built stage by stage in public. Stages 1 to 8 are done: intake, guard, incidents, AI investigator,
human approvals, executor, audit chain, retention, operator console, an attack simulator and
security scanning. Scale testing and packaging come next. See [docs/PROGRESS.md](docs/PROGRESS.md)
for what is done and what is open, and [docs/DECISIONS.md](docs/DECISIONS.md) for why.

## How it works

```mermaid
flowchart LR
    App["AI app or agent"] -->|"signed events, SDK"| API["API"]
    App -->|"tool calls"| GW["MCP gateway"]
    API --> Guard["Inline guard (OPA policy)"]
    GW --> Guard
    API --> PG[("Postgres, row-level security")]
    PG --> Relay["Outbox relay"] --> Bus["Redis stream"] --> Workers["Workers and detection"]
    Workers --> Inc["Incidents and alerts"]
    Inc --> Inv["AI investigator (LangGraph)"]
    Inv --> Human["Human approval in the console"]
    Human --> Exec["Executor and verify"]
    Audit["Audit hash chain"] -.- Exec
    Audit -.- Human
```

- **Every tenant is isolated** with forced row-level security. Cross-tenant attacks are part of
  the red team.
- **Policy fails closed.** The guard blocks before the model sees an instruction or a secret.
- **The model only advises.** Code rules limit its choices, and a person approves every action.
- **Every action is checked after it runs**, and recorded in a tamper-evident audit chain.

## Measured, not claimed

These are HawkXDR's own scenarios, written by the people who built it. They are not a benchmark
and not an independent test. Method and every gap are in [docs/REDTEAM.md](docs/REDTEAM.md).

| What | Result |
|---|---|
| Attack scenarios (seeded, repeatable) | 82: 57 blocked (70%), 67 blocked or noticed (82%) |
| Cross-tenant, approval abuse, SSRF | 17 of 17, 7 of 7, 4 of 4 blocked |
| Known gaps | 9 still open and listed, 6 accepted design limits |
| Ordinary traffic | 0 of 80 wrongly blocked, 4 of 80 flagged |
| Tests | 1,868 backend, 89 console, 61 stack checks (`make gate`), 2 of them only when the metrics profile runs |

The AI investigator is measured too: on 50 clean cases its final action was acceptable 76% of the
time, about the same as always escalating (72%). The code rules around the model matter more than
the model. See [docs/EVALS.md](docs/EVALS.md).

## Requirements

Docker with Compose, [uv](https://docs.astral.sh/uv/), and make. uv installs Python 3.12.

## Run locally

```bash
cp .env.example deploy/.env   # then fill in the Compose passwords and HAWKXDR_MASTER_KEY
make up
curl http://127.0.0.1:8000/readyz
```

The database roles and passwords are created when the Postgres volume is first
initialised. To change a password later, alter the role or remove the volume.

Jaeger, the local trace viewer, is at http://127.0.0.1:16686.

**Upgrading a volume created before stage 1c:** set `HAWKXDR_RELAY_PASSWORD` in
`deploy/.env`, then run `make roles` before `make up`.

**Upgrading a volume created before stage 6c:** set `HAWKXDR_AUDIT_PASSWORD` and `AUDIT_ANCHOR_KEY`
(`openssl rand -hex 32`, not the master key) in `deploy/.env`, then run `make roles` before
`make up`. Compose will not start without them. See `docs/AUDIT.md`.

**Upgrading a volume created before stage 6d:** set `HAWKXDR_RETENTION_PASSWORD` in
`deploy/.env`, then run `make roles` before `make up`. Compose will not start without it.
Nothing is deleted until you set a retention period; see `docs/RETENTION.md`.

`make migrate` applies migrations and creates the next three monthly `events` partitions.
The `maintenance` service keeps them ahead, at start-up and daily. Kubernetes will use a
CronJob running `hawkxdr-admin ensure-partitions` instead (stage 9).

`HAWKXDR_MASTER_KEY` is 64 hex characters (`openssl rand -hex 32`). It encrypts signing
secrets: back it up, because without it they cannot be used.

## Manage tenants

```bash
docker compose -f deploy/docker-compose.yml run --rm api hawkxdr-admin --help
```

Commands: `create-org`, `create-app`, `issue-api-key`, `rotate-api-key`, `revoke-api-key`,
`issue-signing-secret`, `rotate-signing-secret`, `revoke-signing-secret`, `ensure-partitions`,
`dlq-list`, `dlq-replay`, `dlq-purge`.
A raw API key or signing secret is printed once. API keys are stored hashed, signing
secrets encrypted.

## Send events

`POST /v1/events` needs an API key with the `events:write` scope (`--scope events:write`)
and a signing secret. The request format is in `http://127.0.0.1:8000/docs`; `sdk/` holds
the Python client. With `HAWKXDR_API_KEY`, `HAWKXDR_KEY_ID` and `HAWKXDR_SIGNING_SECRET` set:

```bash
uv run --no-project --python 3.12 --with ./sdk python examples/send_event.py
```

### Failed logins

Send an `auth.login_failed` event for every failed sign-in:

| Field | Content |
|---|---|
| `actor.id` | The account that was tried. |
| `source` | Where the attempt came from, such as an IP address. Optional, but without it one source trying many accounts is not seen. |

Never put the password or token that was tried anywhere in an event. The failed-login rules read
only these two fields. Separately, the first 8 KB of up to 32 strings in any event's `attributes`
are searched for a provider key, a private key or a connection string with a password; a find
opens a critical incident that names the rule, never the value.

Refused HawkXDR API keys and agent tokens are answered `401`, and past 20 a minute from one
address `429`. That is a throttle, not a report: it opens no incident.

```bash
uv run --no-project --python 3.12 --with ./sdk python examples/failed_login.py
```

## Processing

`relay` publishes stored events to Redis Streams and `worker` processes them (two by default;
`docker compose -f deploy/docker-compose.yml up -d --scale worker=4`). When processing falls
behind, `POST /v1/events` answers 503 with `Retry-After`.

A message that keeps failing goes to the dead-letter queue:

```bash
docker compose -f deploy/docker-compose.yml exec api hawkxdr-admin dlq-list
```

`dlq-replay <id>` delivers one again after the cause is fixed; `dlq-purge` deletes them all.

While Postgres or Redis is down, workers stop consuming and messages wait; an outage costs
no attempts. Intake also answers 503 once `OUTBOX_INTAKE_LIMIT` events are waiting for the
relay.

## Inline guard

```python
async with HawkXDRClient(url, signer, guard_fail_mode="closed") as client:
    result = await client.guard.check("input", text)
    if not result.allowed:
        ...  # do not pass the content on
```

The API key needs the `guard:check` scope (`examples/guard_check.py`). When the server cannot
be asked, the result comes from `guard_fail_mode` and `client_failure` says why.

Each organization has its own modes, changed with the CLI and applied within
`GUARD_SETTINGS_CACHE_SECONDS` (5):

```bash
hawkxdr-admin guard-settings-show --org-id <org>
hawkxdr-admin guard-settings-set --org-id <org> --actor <your name> --dry-run
```

| Option | Default | Effect |
|---|---|---|
| `--enforcement block\|alert_only` | `block` | `alert_only` answers `alert` instead of `block`, and stores both. |
| `--fail-mode closed\|open` | `closed` | The answer when the policy engine fails or times out. |
| `--dry-run` / `--no-dry-run` | off | Always answers `allow`, and says in `would_have_action` what it would have been. |
| `--kill-switch` / `--no-kill-switch` | off | Runs no rule and answers `allow`; checks are still recorded, as bypassed. |

## Incidents

| Rule | Opens when | Severity |
|---|---|---|
| `brute_force_login` | 5 failed logins for one actor, or from one source, within 5 minutes | high, critical from the 20th |
| `password_spraying` | 15 different accounts of one application with a failed login within 5 minutes (`PASSWORD_SPRAYING_THRESHOLD`, `PASSWORD_SPRAYING_WINDOW_SECONDS`) | high |
| `repeated_guard_blocks` | 5 blocked checks by one actor or session within 10 minutes | medium |
| `critical_single_match` | one check matches a leaked provider key, private key or connection string, or an event holds one in an attribute | critical |

Later items join the incident until the rule's window passes with none (1 hour for critical
matches) or someone resolves it. Statuses go `open` → `acknowledged` → `resolved`, or `open` →
`resolved`, and never back.

```bash
hawkxdr-admin incidents-list --org-id <org> --status open
hawkxdr-admin incidents-show --org-id <org> --incident-id <id>
hawkxdr-admin incidents-ack --org-id <org> --incident-id <id> --actor <your name>
hawkxdr-admin incidents-resolve --org-id <org> --incident-id <id> --actor <your name>
```

A new rule is a module in `backend/src/hawkxdr/incidents/rules/` that defines `rule`.

### Evidence

When an incident opens or gets more severe, a worker stores what its items looked like, with
personal data and secrets masked, and `incidents-show` prints it. Masking runs only in the
workers, with [Presidio](https://github.com/microsoft/presidio) and the `en_core_web_sm`
model built into the image; nothing is downloaded or called at runtime.

- Masked: emails, phone and card numbers, Aadhaar-, PAN- and SSN-shaped numbers, IP
  addresses, person names, keys, tokens, private keys, connection strings and fields such as
  `password`. Actors, sessions and sources are shortened (`a***@example.com`, `203.0.x.x`).
- Read from an event: `content` (`ai.input`, `ai.output`); `tool`, `arguments`
  (`ai.tool_call`); `resource`, `action`, `record_id` (`data.record_access`); `outcome`,
  `reason`, `username`, `email` (`auth.*`). Other attributes are only counted. For an event
  that held a secret, the matching rule is listed, not the value.
- At most 20 items per incident, 500 characters per field and 2 KB per item.
- If an item cannot be masked, nothing of it is stored and it is marked `unavailable`.
  `evidence_status` on the incident is `pending`, `ready` or `unavailable`.

Masking is not a guarantee: [docs/EVALS.md](docs/EVALS.md) has the measured results. Evidence
is caller-supplied data, never instructions.

### Alerts

`hawkxdr-alerts` sends one alert per incident per destination (and one more per severity
increase) to a Slack incoming webhook or a signed generic webhook. Destinations are per
organization; their URLs and keys are stored encrypted and never shown again.

```bash
echo "$SLACK_WEBHOOK_URL" | hawkxdr-admin alerts-add --org-id <org> --name soc --kind slack --url-stdin
hawkxdr-admin alerts-list --org-id <org>          # hosts only
hawkxdr-admin alerts-test --org-id <org> --destination-id <id>
```

Alerts carry masked evidence only, and replace actors, sessions and sources with keyed
pseudonyms. Setup, the payload and a receiver that verifies signatures are in
[docs/ALERTS.md](docs/ALERTS.md).

## Tracing

The API, relay and workers export OTLP traces when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
Compose sends them to Jaeger; `OTEL_SDK_DISABLED=true` turns tracing off, and
`OTEL_TRACES_SAMPLER` with `OTEL_TRACES_SAMPLER_ARG` (for example
`parentbased_traceidratio` and `0.1`) samples. One request is one trace, with a branch per
event. The API returns its ID in `X-HawkXDR-Trace-Id`, and JSON logs carry `trace_id` and
`span_id`. Spans hold identifiers and outcomes, never event data, SQL or credentials.

## Metrics

`make observability-up` starts an optional Prometheus and Grafana with one dashboard, on
127.0.0.1; `make up` does not start them. Set `GRAFANA_ADMIN_PASSWORD` in `deploy/.env` first.
Metrics carry counts under words from a fixed list, with no tenant data. They do not measure
speed or capacity. See [docs/OBSERVABILITY.md](docs/OBSERVABILITY.md).

## Gate check

```bash
make up && make gate
make bench-guard   # guard latency against the running stack, written to docs/EVALS.md
```

`make gate` checks the running stack and prints PASS or FAIL per check, exiting non-zero on
any failure: two healthy workers; a signed event accepted, stored and processed once, with a
connected trace in Jaeger; tampered, replayed and expired requests refused with 401; one
tenant unable to read another's rows; a repeated `event_id` stored once; and the guard
allowing, blocking, failing closed and applying one tenant's dry run; and five failed logins
making one incident with masked evidence. Two checks of the metrics profile are skipped unless
it is running. Each run leaves
two tenants named `gate-A-…` and `gate-B-…` behind. It needs full trace sampling.

## Develop

```bash
make lint typecheck test   # tests start real Postgres and Redis containers
make fmt
uv run --directory backend pre-commit install
```

## License

[Apache-2.0](LICENSE)
