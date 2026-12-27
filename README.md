# HawkXDR

Open-source, multi-tenant security platform for AI apps and AI agents.
**AI investigates, policy blocks, a human approves, the system acts and proves it worked.**

**Status: early (v0.1.0).** You run it yourself with Docker Compose. It has only been run on one
development machine, it is not deployed anywhere, and it is not ready for production.
[CHANGELOG.md](CHANGELOG.md) says what is in it and its known limits.

[Quick start](#quick-start) · [Documentation](#documentation) · [Future work](#future-work) ·
[Making a release](#making-a-release)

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
- **Policy fails closed**, unless an organization chooses otherwise. The guard is asked before the
  model sees a text; what its rules miss is listed in the red-team results.
- **The model only advises.** Code rules limit its choices, and a person approves every action.
- **Every action is checked after it runs**, and recorded in a hash chain. What that chain proves,
  and what it does not, is in [docs/AUDIT.md](docs/AUDIT.md).

## Measured, not claimed

These are HawkXDR's own scenarios, written by the people who built it. They are not a benchmark
and not an independent test. Method and every gap are in [docs/REDTEAM.md](docs/REDTEAM.md).

| What | Result |
|---|---|
| Attack scenarios (seeded, repeatable) | 82: 57 blocked (70%), 67 blocked or noticed (82%) |
| Cross-tenant, approval abuse, SSRF | 17 of 17, 7 of 7, 4 of 4 blocked |
| Known gaps | 9 still open and listed, 6 accepted design limits |
| Guard speed | The target, a p99 of 50 ms, is **not met** ([docs/EVALS.md](docs/EVALS.md)) |
| Ordinary traffic | 0 of 80 wrongly blocked, 4 of 80 flagged |
| Tests | 1,888 backend, 89 console, 61 stack checks (`make gate`), 2 of them only when the metrics profile runs |

The AI investigator is measured too: on 50 clean cases its final action was acceptable 76% of the
time, about the same as always escalating (72%). The code rules around the model matter more than
the model. See [docs/EVALS.md](docs/EVALS.md).

## Quick start

From a clean clone to a blocked tool call and an incident on screen. Run every step in the same
terminal (bash or zsh), from the repository's folder.

**You need** git, Docker with Compose, make, curl, openssl and
[uv](https://docs.astral.sh/uv/), which installs Python 3.12 itself. The ports 8000, 8080, 8100
and 16686 must be free on 127.0.0.1.

**1. Clone.**

```bash
git clone https://github.com/Sasanksurya/hawkxdr.git
cd hawkxdr
```

**2. Make the passwords and keys.** This writes eight random values to `deploy/.env`, which git
ignores. If the file exists already, it refuses to replace it.

```bash
(
  set -o noclobber
  umask 077
  for name in POSTGRES_PASSWORD HAWKXDR_OWNER_PASSWORD HAWKXDR_APP_PASSWORD \
    HAWKXDR_RELAY_PASSWORD HAWKXDR_AUDIT_PASSWORD HAWKXDR_RETENTION_PASSWORD \
    AUDIT_ANCHOR_KEY HAWKXDR_MASTER_KEY; do
    echo "$name=$(openssl rand -hex 32)"
  done > deploy/.env
)
```

Keep a copy of `HAWKXDR_MASTER_KEY`: stored secrets cannot be read without it. Every other setting
has a default; [.env.example](.env.example) lists the names.

**3. Build and start.** The first build downloads the images and packages; it can take several
minutes. The last command waits until the API answers `"status":"ready"`. Until then it prints a
few `connection reset` lines, which are harmless.

```bash
make up
curl -fsS --retry 30 --retry-delay 2 --retry-all-errors http://127.0.0.1:8000/readyz
```

**4. Make an organization, an application and its keys.** Each admin command takes a few seconds,
and prints a `LangChainPendingDeprecationWarning` that you can ignore.

```bash
admin() { docker compose -f deploy/docker-compose.yml exec -T api hawkxdr-admin "$@"; }

org=$(admin create-org "Example" | sed 's/^org_id: //')
app=$(admin create-app --org-id "$org" "Example app" | sed 's/^app_id: //')
key=$(admin issue-api-key --org-id "$org" --app-id "$app" --name quick-start \
  --scope events:write --scope guard:check)
secret=$(admin issue-signing-secret --org-id "$org" --app-id "$app")

export HAWKXDR_API_KEY=$(echo "$key" | sed -n 's/^api_key: //p')
export HAWKXDR_KEY_ID=$(echo "$secret" | sed -n 's/^key_id: //p')
export HAWKXDR_SIGNING_SECRET=$(echo "$secret" | sed -n 's/^signing_secret: //p')
```

**5. Send an event and ask the guard.** The prompt is allowed; the tool call, which reads
`../../etc/passwd`, is blocked. The very first check after a start can be too slow: it then says
`no decision from the server: timeout` and blocks, because the example fails closed. Run it again.

```bash
uv run --no-project --python 3.12 --with ./sdk python examples/send_event.py
uv run --no-project --python 3.12 --with ./sdk python examples/guard_check.py
```

**6. Cause an incident.** The first line switches the AI investigator on for this organization.
Unless you configured a model provider, it is the built-in `fake` one, which calls no model. Then
five failed logins open one incident, `brute_force_login`. If the list is empty, run the last line
again: it can take a few seconds.

```bash
admin investigator-set --org-id "$org" --actor me --enable
uv run --no-project --python 3.12 --with ./sdk python examples/failed_login.py
admin incidents-list --org-id "$org"
```

**7. Look at it in the console.** Open <http://127.0.0.1:8080> and sign in with the
`operator_token` that this prints. It works for 8 hours.

```bash
operator=$(admin operator-add --org-id "$org" --name me --role approver --actor me |
  sed 's/^operator_id: //')
admin operator-token-issue --org-id "$org" --operator-id "$operator" --actor me
```

**Stop it** with `make down`, which keeps the data. To delete the data as well, for good:
`docker compose -f deploy/docker-compose.yml down --volumes`.

## Documentation

| Read | For |
|---|---|
| [ARCHITECTURE](docs/ARCHITECTURE.md) | services, code, data flow, tenant isolation, limits |
| [sdk/README](sdk/README.md) | the Python client |
| [ALERTS](docs/ALERTS.md) | Slack and signed webhooks |
| [MCP_GATEWAY](docs/MCP_GATEWAY.md) | agent tokens, tool approval, what is checked on each call |
| [INVESTIGATOR](docs/INVESTIGATOR.md) | the AI investigator, model providers, budgets |
| [APPROVALS](docs/APPROVALS.md) | operators, approval, execution, verification |
| [CONSOLE](docs/CONSOLE.md) | the operator console |
| [AUDIT](docs/AUDIT.md) | the hash chain, anchors, and what they do not prove |
| [RETENTION](docs/RETENTION.md) | deleting old data |
| [OBSERVABILITY](docs/OBSERVABILITY.md) | metrics and the Grafana dashboard |
| [EVALS](docs/EVALS.md) | every measurement: guard rules and speed, masking, the investigator |
| [REDTEAM](docs/REDTEAM.md) | the attack simulator, its results and the known gaps |
| [THREAT_MODEL](docs/THREAT_MODEL.md) | threats, what stops each, what is left |
| [SECURITY_SCANNING](docs/SECURITY_SCANNING.md) | the scans in CI and `make security` |
| [SECURITY](SECURITY.md) | reporting a vulnerability |
| [PROGRESS](docs/PROGRESS.md) | what is done, and every open point |
| [DECISIONS](docs/DECISIONS.md) | why it is built this way |
| [CHANGELOG](CHANGELOG.md) | releases and known limits |

## Operating it

The database roles and passwords are created when the Postgres volume is first initialised. To
change a password later, alter the role or remove the volume.

`make migrate` applies migrations and creates the next three monthly `events` partitions.
The `maintenance` service keeps them ahead, at start-up and daily.

**Upgrading an older volume.** If it was made before one of these stages, set the variables in
`deploy/.env` and run `make roles` before `make up`. Compose will not start without them.

| Volume from before | Set |
|---|---|
| stage 1c | `HAWKXDR_RELAY_PASSWORD` |
| stage 6c | `HAWKXDR_AUDIT_PASSWORD`, and `AUDIT_ANCHOR_KEY` (`openssl rand -hex 32`, not the master key) |
| stage 6d | `HAWKXDR_RETENTION_PASSWORD` |

The admin CLI runs in the `api` container. This lists its commands:

```bash
docker compose -f deploy/docker-compose.yml exec api hawkxdr-admin --help
```

Where this page writes `hawkxdr-admin ...`, run it that way. A raw key, secret or token is printed
once. API keys are stored hashed, signing secrets encrypted.

## Send events

`POST /v1/events` needs an API key with the `events:write` scope and a signing secret. The request
format is at <http://127.0.0.1:8000/docs>; [sdk/](sdk/README.md) is the Python client, and
`examples/send_event.py` a complete example.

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
| `mcp_rug_pull` | an approved MCP tool's description or schema changed at its server | critical |
| `repeated_gateway_denials` | 5 denied tool calls by one agent token or application within 10 minutes | medium |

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

Every backend service exports OTLP traces when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
Compose sends them to Jaeger, at <http://127.0.0.1:16686>. `OTEL_SDK_DISABLED=true` turns tracing
off, and `OTEL_TRACES_SAMPLER` with `OTEL_TRACES_SAMPLER_ARG` (for example
`parentbased_traceidratio` and `0.1`) samples. One request is one trace, with a branch per event. The API returns its ID in `X-HawkXDR-Trace-Id`, and JSON logs carry `trace_id` and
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

`make gate` checks the running stack from end to end: intake, tenant isolation, the guard,
incidents and alerts, the MCP gateway, the investigator, approvals, execution, the audit chain,
retention, the console and a few red-team attacks. It prints PASS or FAIL for each check and exits
non-zero on any failure. Two checks of the metrics profile are skipped unless it is running. It
restarts some services on the way, needs full trace sampling, and leaves its test organizations
behind.

## Develop

```bash
make lint typecheck test   # tests start real Postgres and Redis containers
make fmt
uv run --directory backend pre-commit install
make console-check         # the console; needs Node 22
make security              # the scans that CI runs
```

## Future work

None of this is built:

- PgBouncer in the Compose stack, and a chaos test that stops services under load.
- Kubernetes manifests.
- Four more fixes for the guard's speed, listed in [ARCHITECTURE](docs/ARCHITECTURE.md#future-work).
  One of them is not approved, because it would delay detection.

## Making a release

For the maintainer. A tag such as `v0.1.0` starts `.github/workflows/release.yml`. It builds the API
and console images and pushes them to GHCR, then creates a GitHub Release with the SDK's wheel and
source archive and the text from the changelog. Nothing goes to PyPI.

**Once, before the first release: protect the tags.** The workflow refuses a tag that is not on
`main`, but that check is in the tagged commit itself. Anyone with write access could tag a commit
with the check taken out. Only a rule in the repository stops that:

1. On GitHub, open **Settings → Rules → Rulesets → New ruleset → New tag ruleset**.
2. Name it `release tags` and set **Enforcement status** to **Active**.
3. Under **Bypass list**, add **Repository admin** and nobody else.
4. Under **Target tags**, choose **Add target → Include by pattern** and enter `v*`.
5. Tick **Restrict creations**, **Restrict updates**, **Restrict deletions** and **Block force
   pushes**, then **Create**.

**For each release:**

1. On a branch, set the new version in `sdk/pyproject.toml`, `backend/pyproject.toml` (then
   `uv lock --directory backend`), `console/package.json` (then `npm install --package-lock-only`
   in `console/`) and `backend/src/hawkxdr/api/app.py`. Add a dated section to `CHANGELOG.md`. Merge
   it to `main`.
2. **Wait for green CI before tagging.** The release workflow does not look at CI. Both **CI** and
   **Security** must say `success` for this exact commit:

   ```bash
   git switch main && git pull --ff-only
   gh run list --commit "$(git rev-parse HEAD)"
   ```

3. Ask the same check the workflow uses. It prints `v0.1.0 may be released`, or why not:

   ```bash
   python3 deploy/release_check.py --tag v0.1.0
   ```

4. Tag that commit and push only the tag:

   ```bash
   git tag -a v0.1.0 -m "HawkXDR v0.1.0"
   git push origin v0.1.0
   ```

5. Follow it under **Actions → Release**. After the first release, look at the two packages on your
   profile's **Packages** tab: if GitHub made them private, change that in each package's settings.

**If it fails,** press **Re-run failed jobs**. That is safe: images already pushed from this commit
are left alone, and a release that exists is never changed. Do not move the tag. If the fix needs a
new commit, release the next version instead (`v0.1.1`): the workflow refuses to replace an image
that was pushed from another commit.

## License

[Apache-2.0](LICENSE)
