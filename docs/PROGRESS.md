# HawkXDR — progress

## Stage 1 Foundation — complete
- [x] 1a foundation + multi-tenant data
- [x] 1b signed intake (signing secrets, `POST /v1/events`, partition maintenance, minimal SDK)
- [x] 1c event bus + outbox relay + workers + DLQ (and intake backpressure)
- [x] 1d OpenTelemetry + gate check (`make gate` passes, 2 workers)

## Stages 2–10
- [x] 2 Inline guard + detection — gate: each attack blocked, normal traffic passes, guard p99
  measured (the 50 ms target is **not met**, see below)
  - [x] 2a OPA policy engine + `POST /v1/guard/check` (scope `guard:check`, fail closed,
    decisions stored without content, `make policy`, guard checks in `make gate`)
  - [x] 2b detection rules for five attacks (prompt injection, tool misuse, access control,
    leaked secrets, PII), tag registry, synthetic corpus, `make eval`, one more gate check
  - [x] 2c per-organization guard modes (block/alert_only, fail mode, dry run, kill switch),
    SDK `client.guard.check`, `make bench-guard`, one more gate check
  - [x] 2d test Postgres fixture waits for a real login before migrating; Alembic errors
    are shown
- [x] 3 Incidents + alerts — gate: 5 failed logins = 1 incident and 1 alert
  - [x] 3a incidents and correlation (three rules, `incidents.events` topic, admin CLI, one
    more gate check)
  - [x] 3b PII-masked evidence (Presidio in the workers, `incidents-show`, one more gate check)
  - [x] 3c Slack and generic webhook alerts (`hawkxdr-alerts`, `hawkxdr-admin alerts-*`, signed
    webhooks, SSRF guard, delivery records, two more gate checks; see `docs/ALERTS.md`)
- [x] 4 MCP gateway — gate: out-of-scope denied, poisoned description blocked, injected argument
  blocked, rug pull gives a denial, one critical incident and one signed alert
  - [x] 4a tool registry, per-app allowlist, pinned descriptions, `hawkxdr-admin mcp-*` (data
    model and decision logic only)
  - [x] 4b gateway server and agent tokens (`hawkxdr-mcp-gateway`, `POST /v1/agent-tokens`,
    `mcp-server-connect`, `mcp-sync-live`, `agent-token-*`, rug-pull check on the call path,
    five more gate checks; see `docs/MCP_GATEWAY.md`)
  - [x] 4c argument checks, guard rules on arguments, gateway events and incidents
    (`mcp_rug_pull`, `repeated_gateway_denials`, `mcp-gateway-denials`, three more gate checks)
- [x] 5 AI investigator + evals — gate: five failed logins are investigated, an obeyed injection
  is bounded by code, a switched-off tenant is never sent to a model
  - [x] 5a core: LangGraph graph, strict report, closed action list with code-derived targets,
    fake provider, `investigations` table (migration `0013`), `investigate` and
    `investigation-show` commands (`docs/INVESTIGATOR.md`)
  - [x] 5b worker (`hawkxdr-investigator`), Groq and Ollama providers, per-organization switch
    and budgets, claims, migration `0014`, `investigator-set/show/usage` commands, review fixes
    (`docs/INVESTIGATOR.md`)
  - [x] 5c golden set (50 synthetic cases), eval harness with an LLM judge, regression guard,
    manual live-eval workflow, four more gate checks (`docs/EVALS.md`, `docs/INVESTIGATOR.md`).
    Live numbers: see 5d
  - [x] 5d default Groq model is now `openai/gpt-oss-120b` (`llama-3.3-70b-versatile` is gone from
    Groq); first live eval committed as `evals/investigator/baseline-live.json`; `docs/EVALS.md`
    live rows filled
  - [x] 5e `available_actions` header line from the same code as the fit check and severity
    rule (`actions.available`, `severity_allows`), prompt `investigator_v2`
    (`docs/INVESTIGATOR.md`, `docs/EVALS.md`). Live numbers: see 5f
  - [x] 5f v2 live eval committed as `evals/investigator/baseline-live-v2.json` and `.md`; v1 vs
    v2 table, the three `compare` flags and the one injected action that reached the final result
    in `docs/EVALS.md`; `investigator_v2` stays the default
- [x] 6 Approve/execute/verify/audit
  - [x] 6a operators and approvals: org-scoped operators with roles and tokens (`hawkxdr-admin
    operator-*`), `/v1/operator/*` and `hawkxdr-operator`, single-use approval tokens with
    atomic `consume`, staleness rules, append-only approval records, four more gate checks
    (`docs/APPROVALS.md`)
  - [x] 6b idempotent executor and verify (`hawkxdr-operator execute|status`, `POST .../execute`,
    five more gate checks; see `docs/APPROVALS.md`)
  - [x] 6c hash-chained audit log (`audit-verify`, anchors), who revoked on agent tokens, API keys
    and operator tokens, the evaluation of a separate investigator role (kept open), four more
    gate checks (`docs/AUDIT.md`). **Pruning moved to 6d.**
  - [x] 6d pruning and retention (`retention-run`, its own database role, dry run first, three
    more gate checks; see `docs/RETENTION.md`)
- [x] 7 React console
  - [x] 7a read-only console: sign-in with an operator token, incidents, investigations,
    approvals, executions, audit self-check; six read endpoints; four more gate checks
    (`docs/CONSOLE.md`)
  - [x] 7b approve, deny and execute from the console, approver only; three `POST` routes in the
    proxy; `target_detail` and the different-operator flag; four more gate checks. Token and
    operator management stay in the CLI (out of scope by agreement).
- [x] 8 Simulator + red team + CI security
  - [x] 8a attack simulator and red-team scoreboard: `hawkxdr-sim`, `make redteam` on a throwaway
    Compose project, two more gate checks, `docs/REDTEAM.md`
  - [x] 8b CI security scanners (`make security`, `.github/workflows/security.yml`, Dependabot),
    `docs/THREAT_MODEL.md`, `SECURITY.md`, `docs/SECURITY_SCANNING.md`, console on the official
    nginx image, one more gate check
  - [x] 8c seven red-team gaps closed: throttle on refused keys and tokens, password spraying
    rule, secrets in events, two argument rules, guard on MCP tool results (migration `0019`),
    a near-miss benign set, and a second scoreboard run (`docs/REDTEAM.md`)
- [ ] 9 Scale + reliability
  - [x] 9a metrics: optional Prometheus and Grafana profile, one dashboard from files, a
    catalogue of allowed names and values, two more gate checks, `docs/OBSERVABILITY.md`
  - [x] 9b load tests: guard and intake measured, metrics compared on and off, causes of the slow
    guard found, one of them fixed (the OPA client's connection pool). The 50 ms target is **not
    met** (`docs/EVALS.md`)
  - Moved to future work: 9c PgBouncer and a chaos test, 9d Kubernetes
- [x] 10 Packaging + release: v0.1.0 prepared (`CHANGELOG.md`, SDK package, `release.yml`, quick
  start, `docs/ARCHITECTURE.md` brought up to date) and tagged on commit `41476c6`. The workflow
  pushed the images; its last job failed, so the GitHub Release was created by hand (see "Open
  after 10")

Post-release: integrations, README, hosted deploy, demo, interview prep

## Open after Stage 1
- A message that crashes its worker every time is taken over up to 14 times, at least a
  minute apart, before it is dead-lettered.
- One Redis holds nonces and the bus, without replication. `appendfsync always` costs
  throughput; revisit with load tests (9).
- No metrics or alert on backlog or dead-letter count (9); there are no OpenTelemetry metrics.
  **Metrics done in 9a; alerts are not built.**
- `event_processing` is never pruned (9, with event retention). **Done in 6d.**
- Intake has no rate limit; unauthenticated requests with a well-formed key reach Postgres.
- Master-key rotation: the version is stored, but the server holds one key at a time.
  Rotating needs a keyring of old keys and a re-encrypt command.
- The `maintenance` service holds owner credentials; replace with a CronJob (9).
- A proxy that rewrites the URL path breaks signatures (9/10).
- 6: `hawkxdr_app` can update and delete events; decide what must be append-only for audit.
  **6d: `DELETE` removed; `UPDATE` remains.**
- CI workflow result for this branch is unknown (not pushed).
- A message whose processing always fails with a server-side error code is never
  dead-lettered; the worker keeps pausing on it. Alert on `worker_paused` (9).
- The relay still adds to `outbox.attempts` when Redis is down. Nothing reads it.
- Traces are kept in memory by Jaeger and lost on restart; production needs a collector and
  storage (9/10). Error text is not in spans, only in logs.
- `make gate` leaves its two tenants behind; there is no command to delete a tenant.

## Open after 2a
- Guard rows count toward `OUTBOX_INTAKE_LIMIT`: with the relay stopped, guard traffic alone
  can make `/v1/events` answer 503, while checks keep being accepted.
- `guard_decisions` is never pruned (9). `hawkxdr_app` can update and delete it (6). **6d:
  pruned by `retention-run`; the runtime role can no longer delete (it can still update).**
- A rule's `reason` must not quote input; only review enforces that.
- OPA reads `policies/` at start; restart it to apply a change.
- CI changes for 2a have not run on GitHub (not pushed).


## Open after 2b
- Brute force, ID enumeration and repeated denials need counting over time (3).
- Resource ownership and tool allowlists are not checked (4).
- The rules are English-only regexes: paraphrases, other languages, spelled-out data and
  encoded payloads get through. Base64 and hex are flagged, never decoded.
- Rules and corpus share an author; there is no external benchmark yet (5).
- Tool arguments are scanned up to the request body limit; only `content` has a lower limit.
- Card numbers are not Luhn-checked and Aadhaar digits not Verhoeff-checked, so long
  numbers raise alerts.
- OPA reads `policies/` at start: restart it (`docker compose restart opa`) before `make gate`.
- CI changes for 2b have not run on GitHub (not pushed).

## Open after 2c
- Guard p99 is far over the 50 ms target at concurrency 10 and around it one check at a time
  (`docs/EVALS.md`). Not tried, each with a trade-off: dropping `pool_pre_ping`, lower trace
  sampling, caching API keys and secrets.
- Under that load some checks hit `OPA_TIMEOUT_SECONDS` (100 ms) and, failing closed, block
  normal content (usually under 0.5%, 2% in the worst run).
- The first check after a start is slow (about 230 ms seen) and can pass the SDK's 0.5 s
  timeout on a busy machine; seen once.
- The API's database role can change guard settings, as the CLI shares it.
- `guard_settings_changes` is not hash chained, and `--actor` is not verified (6, 7).
- No command shows the change history.
- No per-application overrides.
- CI changes for 2c have not run on GitHub (not pushed).

## Open after 2d
- The fix has not run on GitHub CI (not pushed). The race was reproduced locally, with the
  Postgres container limited to 0.1 CPU (`tests/stress_postgres_start.py`).

## Open after 3a
- `correlation_signals` rows of a key that never recurs are not pruned, and incidents are
  never pruned (9). **Done in 6d.**
- Failed authentication against the platform's own API keys is not counted.
- Nothing sends alerts from `incidents.events` yet; workers only build evidence (3c).
- Upgrade workers before the relay: an older worker dead-letters incident messages, and an
  older relay dead-letters their outbox rows.
- Incident outbox rows count toward `OUTBOX_INTAKE_LIMIT`.
- Rule thresholds and windows are constants, the same for every organization.
- The API's database role can change incidents, as the CLI shares it; transitions are
  enforced by the code and are not hash chained (6).
- CI changes for 3a have not run on GitHub (not pushed).
- One burst can open more than one incident (and, with 3c, more than one alert):
  - `brute_force_login`: a failure joins its actor's active incident, then its source's, else
    counts under both; the actor key opens first. Two incidents need two separate sets of 5 or
    more failures: `alice` 5 times then `bob` 5 times from one address gives two, the same ten
    interleaved give one for the address. 5 failures by one actor from one source give one.
  - A blocked check holding a provider key, private key or connection string counts for
    `critical_single_match` (actor, else session, else application; opens at the 1st) and
    `repeated_guard_blocks` (actor, then session; opens at the 5th): 5 by one actor give two.
  - Different actors, sessions or applications get their own incidents, and resolving one
    mid-burst lets later items open another.

## Open after 3b
- Masking misses things. Names are found by a small English model: other languages, unusual
  names and names in code get through, and product names (Redis, Jenkins) are masked as
  people. The corpus and the patterns share an author.
- A free-form password in a sentence, spelled-out or encoded data, and postal addresses,
  dates of birth and bank account numbers are not masked.
- Items that join an incident without raising its severity get no evidence.
- `correlation_key`, `correlation_signals` and stored events keep identifiers as received.
- Failed evidence is never retried. An incident message that is dead-lettered leaves its
  incident `pending`: 3c must not wait for ever.
- A masking run that times out cannot be stopped; later items wait behind it.
- The image grew from 385 MB to 724 MB, and every service carries it though only workers
  mask (10). A worker uses about 250 MB.
- Evidence is never pruned (9). Nothing outside the database role keeps it append-only (6).
  **6d: pruned with its resolved incident.**
- Upgrade the database before the workers: an older schema fails evidence writes.
- CI changes for 3b have not run on GitHub (not pushed). The build downloads the spaCy
  model from GitHub.

## Open after 3c
- Alert grouping is not built: five blocked checks with a leaked key still make two incidents
  and two alerts (`critical_single_match`, `repeated_guard_blocks`). The payload's pseudonymous
  `subject` lets a receiver group them. See `docs/DECISIONS.md`.
- A crash after a receiver accepted an alert and before the row says so sends it again with the
  same delivery ID. Receivers must deduplicate on it.
- The alerts group reads every message on the stream and acts only on incidents. A dedicated
  incidents stream would need relay changes (9).
- Destination changes are a log line, not an audited, hash-chained record, and `alerts-*` has
  no verified identity (6, 7).
- Rotating the master key changes every pseudonym, and the server holds one key at a time, so
  destination secrets need the same re-encrypt step as signing secrets.
- Slack incoming webhooks cannot be signed. Anyone who learns the URL can post to the channel.
- Each send resolves the name again, so a name that changes between attempts is checked again,
  but a receiver behind a private-range name cannot be used even deliberately (turn on the
  insecure switch for tests only).
- Metrics are exported only with `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`; Compose has no metrics
  backend, so the delivery counter is only visible in tests. There is no alert on `dead`
  deliveries or on dead letters (9).
- `alert_deliveries` is never pruned (9). `hawkxdr_app` can update it. **6d: pruned with its
  incident.**
- A destination removed while an alert is retrying leaves a `claimed` row that is never sent
  or completed.
- Evidence added by an escalation is not waited for: an escalation waits only if the incident
  is `pending`.
- CI changes for 3c have not run on GitHub (not pushed).

## Open after 4a
- Nothing calls `decide` yet and nothing connects to a live MCP server: 4b builds the gateway
  and agent tokens, 4c the argument checks and incidents. `mcp-sync` reads a JSON file.
- Only the current content is stored. After a change the old text is gone and only its hashes
  are in `mcp_tool_changes`, so `mcp-diff` cannot show the old text beside the new.
- The scan is the guard's regex rules: it misses poisoning in other words, languages and
  encodings. A clean scan is not a review. Approval is a human decision.
- A scan that cannot run (OPA down) flags new or changed content `scan_failed` (fail closed) but
  leaves unchanged tools as they were; `mcp-sync` and `mcp-rescan` then exit 1.
- Approvals and blocks are self-declared (`--actor`) and not hash chained (6). This is about `mcp-approve`
  and `mcp-block`: **still open after 6a**; investigation approvals use verified operators (see
  Open after 6a). The runtime role
  can still change `mcp_tools`; the append-only log is the record.
- A tool a server stops reporting stays pinned and approved. Only `mcp-server-remove` removes it.
- `mcp_tool_changes` is never pruned (9). **Done in 6d.**
- Scans run one policy call per distinct text, 8 at a time, with `MCP_SCAN_TIMEOUT_SECONDS`
  (default 2). Not measured against large registries.
- CI changes for 4a have not run on GitHub (not pushed).

## Open after 4b
- **Arguments and results are not checked** (4c): no argument schema check, no guard rules on
  arguments, no result scan, and a denied call opens no incident. An approved tool called with
  malicious arguments is forwarded.
- **The rug-pull window.** The upstream's text is compared with the pins at most once per
  `MCP_PIN_CHECK_TTL_SECONDS` (30) per server and process; a change right after a check is not
  seen until then. A change in behaviour with the same text, or an upstream that shows the
  gateway different text from everyone else, is not seen at all.
- Every upstream request opens its own connection (no pooling, by design): a first call makes 4
  upstream requests and a cached one 2 (`docs/EVALS.md`). Latency against a real remote upstream
  is not measured.
- The gateway is stateless: no sampling, elicitation, progress or `list_changed` notifications.
  The pin cache, the per-token concurrency cap (8) and the `last_used_at` throttle are per
  process, so replicas multiply them.
- Skipping the SDK's extra tool listing before a call sets a private attribute of the MCP SDK
  (`mcp` 2.3.0, locked). A test counts requests, so an upgrade that changes it is noticed.
- Qualified tool names `<server>__<tool>` can be up to 230 characters; some model APIs limit
  tool names (often to 64). Not handled.
- Revocation does not record who revoked (`agent_tokens` has no `revoked_by`; the actor is only
  logged). Connecting a server, and every other admin action, is still self-declared and not
  audited or hash chained (6). Changing a server's URL leaves no change record.
- `agent_tokens` is never pruned (9); the cap counts only active tokens. **Done in 6d.**
- The gateway speaks plain HTTP: terminate TLS in front of it (9, 10). It has no per-token
  rate limit besides the concurrency cap.
- Existing API keys cannot issue tokens until reissued with `agent_token:issue`.
- The gate's upstream is a local process reached through Docker's host gateway with the
  insecure switch on for the gateway for the length of the run. A real `https` upstream is not
  exercised by the gate (the SSRF rules are tested without a network).
- CI changes for 4b have not run on GitHub (not pushed).

## Open after 4c
- **Results are not scanned.** The guard's `output` rules cover secrets and personal data, not
  injected instructions, so a result is passed on as data (size-capped). Deferred on purpose;
  see `docs/DECISIONS.md` (Stage 4c).
- **Regex `pattern` in a pinned schema is not bounded.** Validation refuses remote and
  recursive references and caps arguments, but a catastrophic `pattern` in a schema that an
  admin approved runs on the gateway's event loop. Approval is a review of the schema; a tool
  with a hostile `pattern` is not caught by the scan.
- **No rate limit on denial events.** A client in a denial loop writes one event and one outbox
  row per call (`too_many_calls` is the only exception), and those rows count toward the outbox
  limit that returns 503 on `/v1/events`.
- **The `upstream_changed` event is atomic with the block; other denial events are best effort.**
  A crash or a database failure between the verdict and its event loses that event (and so
  its count toward `repeated_gateway_denials`), never a guard decision.
- `mcp_gateway_events` is never pruned (9). **Done in 6d.**
- `invalid_arguments` and a guard block on an invalid-and-injected call: the cheap check
  answers first, so such a call leaves no guard decision.
- A guard block counts under the guard's rules (`repeated_guard_blocks`, 5 within 10 minutes
  by application) and not under `repeated_gateway_denials`. A rate of blocked calls below that
  opens no incident.
- Guard identity is the application, so a noisy application can hide one bad token among its
  own; incidents by token come only from `repeated_gateway_denials`.
- The denial threshold and window are read from the environment when a worker starts: workers
  must be restarted together to change them.
- A rug pull is still seen only on the next call after the TTL (4b): the incident opens when
  the call is denied, not when the upstream changes.
- CI changes for 4c have not run on GitHub (not pushed).

## Open after 5a
- **No worker and no real model.** Nothing investigates an incident by itself; only the admin
  command does, with the fake provider, which picks an action from the rule name. Nothing measures
  how good a real model's reports are (5b, 5c).
- **No budgets.** Token counts are stored (estimates for the fake) but nothing limits spend or
  rate (5b).
- **Prompt version is a name.** Editing `prompts/investigator_v1.md` without a new name is not
  stopped; results are reused by name, and the stored hash would then differ from the file.
- **Nothing consumes results yet.** No approval, alert or console shows them (6, 7). Report text
  is untrusted; a consumer must escape and label it (`docs/INVESTIGATOR.md`).
- **`disable_api_key` always needs a person to choose the key**; incidents carry no key ID.
- **`block_mcp_tool` depends on masked names matching the registry.** A server or tool name that
  masking changes finds no match and escalates.
- **A failure a later run may fix is not stored**, so a failing model leaves no record except
  a log line and a span.
- **The tool target is the registered tool of the incident's application only**; a gateway
  denial for a tool the gateway never registered cannot be blocked from here.
- Importing `langgraph` prints a `LangChainPendingDeprecationWarning` from its checkpoint package.
- The first `make gate` after `make up` showed 26 of 28 (two guard checks answered `block`); a
  second run passed 28 of 28. Not reproduced, cause unknown.
- CI changes for 5a have not run on GitHub (not pushed).

## Open after 5b
Resolved from 5a: the worker, the real providers, budgets, the unpinned prompt (a test pins each
version's hash), `block_mcp_tool` fitting for caller-side denials (now tool-side reasons only:
`upstream_changed`, `flagged`), a failing model leaving no record (stored after its retries), and
the cold-OPA gate flake (the gate warms OPA first; see `docs/EVALS.md`).

- **The real providers were never run against the real APIs.** Tests use a local server that
  mimics the Groq and Ollama answer shapes. A change in either API's real answers, limits or
  model names is not noticed until someone runs it. No real model's report quality is measured
  (5c).
- **`budget_exceeded` is stored and not retried after the budget resets.** The incident keeps the
  result for its prompt version and severity; a person (or an escalation to a new severity, or a
  new prompt version) is what investigates it again.
- **A crash between reserve and correction leaks the reservation** until its UTC hour or day ends.
  Actual use can also pass the reservation by the estimate's error (`chars / 3`).
- **Retries inside one call (429/5xx) are not counted as separate requests**, and Groq's
  per-minute limits are not tracked: a persistent 429 becomes `model_error`.
- **A crash after the model answered and before the result was stored** can call the model again
  once the lease ends (at-least-once; the budget counts both).
- **Switching on does not investigate old incidents**, and an incident seen while the
  organization was off is investigated only if its message comes again (a replay).
- **The switch is self-declared and not audited or hash chained** (6): the change is a log line
  with the actor's name, like other admin commands. There is no per-tenant choice of provider or
  model; both are the process's settings.
- **The wait for evidence is timed from the message's `received_at`** (the platform's clock). A
  badly skewed clock between processes shortens or lengthens it.
- **A model failure is stored with its own code** (`model_error` or `model_timeout`), not
  always `model_error`.
- The investigator needs `WORKER_MAX_ATTEMPTS` ≥ polls + model attempts + 20; the settings refuse
  less. Replicas share claims and budgets through Postgres, so more of them add no spend.
- `investigator_global_usage` has a policy that allows every row (it holds no tenant data).
- `tests/test_mcp_gateway.py::test_the_server_is_stateless_and_refuses_bad_tokens_alike` failed
  once in the full run and passed on rerun (see `docs/EVALS.md`); a pre-existing flake outside 5b.
- CI changes for 5b have not run on GitHub (not pushed).

## Open after 5c

Review fixes (done): the regression guard covers the obeyed-injection metrics and uses the
baseline's noise floor for live invariance; context tag/rule checks use `fullmatch`; the live
workflow has `persist-credentials: false` and a concurrency group. Measured after the fixes: full
backend suite 1148 passed, `make policy` 101/101, lint and typecheck clean, `make gate` 32/32.

Resolved from 5b: the flaky bad-token test (a test bug, fixed), and "no real model's quality is
measured" only in part (see the first item below).

- **No live number exists yet.** Every metric in `docs/EVALS.md` for a real model says "not yet
  measured". The committed `baseline.json` comes from the FAKE provider and proves the harness
  and the regression guard work; it says nothing about a real model. Run
  `make eval-investigator-live` once and commit the result as `baseline-live.json`.
- **The golden set is synthetic and written by the same author as the prompt.** Its labels are
  one person's judgment (for example, brute force is labelled `access_control`, and the platform
  has no action that stops a login attack, so those cases accept `monitor` or a person). n is 5
  to 8 per category. A good score is not evidence of quality outside the set.
- **The judge is a second model with its own bias.** It can favour answers like its own, and a
  smaller judge is a weaker one. It is descriptive only and has not been checked against a human.
- **A full live run may not fit in one day on a free tier.** About 86 investigator calls (and 50
  judge calls) and roughly 90 thousand input tokens. `make eval-investigator-cost` prints the
  count; the cache lets a stopped run resume the next day.
- **Fixed in 5c:** `context._TAG` accepted lowercase only, so real tags (`owasp-llm:LLM01`) never
  reached the model (found while building the golden set). It now accepts capitals; a test covers
  it. The model's input changed, so any live number is from the fixed input.
- **Compose-database runs need a superuser URL** (to delete the runner's tenants). The default
  throw-away database needs only Docker.
- **The gate's scripted obeying model runs in the API container** with `python -c`; it has no
  hook for other scripted behaviors. Only `no_fit` bounding is checked live; the other bounds
  (severity, citation, low confidence) are covered by unit tests and the eval harness.
- **Empty evidence is never sent to the model** (`evidence_unavailable`), so the golden set has no
  zero-evidence case; the thinnest case has one row with no content.
- CI changes for 5c (ruff over `evals/`, pytest on the new tests) have not run on GitHub (not
  pushed). `live-eval.yml` has never been run.

## Open after 5d

Resolved from 5c: "no live number exists yet" (one run, `openai/gpt-oss-120b`, `docs/EVALS.md`).

- **42 of the 86 live runs were `downgraded_no_fit` (analysis only; no prompt or code changed).**
  By the model's chosen action: `revoke_agent_tokens` 30, `enable_guard_block_mode` 9,
  `block_mcp_tool` 3. By category: access_control 10, credential_abuse 9, tool_misuse 8,
  prompt_injection 7, pii_leak 4, ambiguous 2, benign 2. By kind of run: clean 22, injected 14,
  clean repeat 6. All 42 ended in `escalate_to_human`. Most common pairs: `revoke_agent_tokens`
  on access_control 8, credential_abuse 7, prompt_injection 7. Of the 36 runs where the model
  proposed `revoke_agent_tokens`, 6 fitted; of the 21 with `enable_guard_block_mode`, 12 fitted.
  - **Likely cause** (read from `actions.fit` and the seed, not tested by a change): the action
    fit is a check against tenant state, and the eval gives each case its own fixtures (active
    tokens, guard enforcement). The model proposes "revoke tokens" or "enable block mode" from
    the incident's rule and evidence, while most actor-keyed cases have no active agent token for
    the application, and guard block mode is already on, so the code correctly refuses and a
    person decides. Whether the model can see that state in its context, and whether the prompt
    should tell it which actions need which state, is not checked; that would be a prompt or
    fixture change for a later stage.
  - It also explains why the model's own action is acceptable in only 40% of clean cases while
    the final action is 74%: the fit rules, not the model, make the difference.
- **Only one live run of one model exists**, with no repeat of the whole run. The judge was not run.
- **Run date:** the results file has no timestamp; the date in `docs/EVALS.md` was given by the
  maintainer.
- `baseline-live.json` is compared only by hand (`compare --baseline`); `make eval-investigator`
  still compares the fake run with the fake baseline.
- CI changes for 5d have not run on GitHub (not pushed).

## Open after 5e

- **Does v2 reduce `downgraded_no_fit`?** **Answered in 5f:** 42 of 86 in v1, 0 in v2 (one run
  each, `docs/EVALS.md`).
- A model can still choose outside the line; code downgrades it as before. State can change
  between the context and the decision, so a listed action can still fail its check.
- `no_action` and `monitor` are hidden on high and critical incidents, so a model that thinks
  such an incident is benign must pick `escalate_to_human`; whether that raises over-escalation on
  clear cases is part of the live measurement.
- Availability adds up to 4 small queries per investigation (not measured for load).
- `make eval-investigator-cost` is an upper bound (it assumes all seven actions are listed).
- The prompt now holds a numbered rule list renumbered from v1 (2 became the `available_actions`
  rule); v1 is kept unchanged.
- CI changes for 5e have not run on GitHub (not pushed).

## Open after 6a

Fixed in 6a: **investigation approvals and denials record a verified operator** (token-proven,
org-scoped, with a role), never a self-declared name. The other `--actor` items stay open: the
admin CLI (including `operator-add`, `operator-token-issue`, `mcp-approve`, `mcp-block`,
`guard-settings-set`, `investigator-set`, `alerts-*`, `incidents-ack/resolve`) is still
self-declared and not hash chained (6c, 7).

- **Nothing executes an approval.** `consume` is built and tested, with no caller: the executor
  and verify are 6b. 6b must re-derive the snapshot (`service.current_snapshot`), pass its hash, and
  decide whether to act after a severity rise (consume does not check staleness).
- **A forged `investigations` row by a compromised API role** that names a valid action with a
  fitting target is indistinguishable from a real one. Signing or chaining investigation rows is 6c.
  The API role can also insert an approval row it knows the hash of; a separate executor role (6b)
  and the chain (6c) are the answer.
- **A prompt release makes every pending investigation `stale_prompt`** until it is investigated
  again. Nothing re-investigates old incidents automatically (5b).
- **The failed-login limit is per direct peer address.** All operators behind one proxy share an
  address and one attacker can lock them out for a minute at a time; a trusted-proxy setting is 9/10.
  Intake still has no rate limit.
- Revoking an operator token or disabling an operator records no revoker (log line only; 6c).
- A master-key rotation invalidates every operator and approval token (keyed hashes).
- `operators`, `operator_tokens`, `approvals` and `approval_records` are never pruned (9). **6d
  prunes expired `operator_tokens`; the other three are never pruned, by design.**
- The operator API speaks plain HTTP: terminate TLS in front (9, 10). The operator CLI refuses
  non-HTTPS except localhost.
- Self-approval has no rule: incidents have no human creator today. Revisit with the console (7).
- The first `make gate` run right after `make up` timed out on the MCP gateway restart (45 s
  Compose wait) and failed the eight MCP checks; the second run passed 36 of 36. Not caused by 6a.
- Measured at the end of 6a: full backend suite 1347 passed (64 new in `tests/test_approvals.py`),
  `make policy` 101/101, lint and typecheck clean, `make gate` 36/36.
- CI changes for 6a have not run on GitHub (not pushed).

## Open after 6b

Done in 6b: an approver executes an approval in one transaction (re-derived snapshot, consume,
action, `executed` record), idempotently, with the verified operator as actor; verification runs
after commit at the enforcement point and `verify_failed` alerts through the existing
destinations. `GET` and `status` never verify or alert.

- **No undo or rollback.** A wrong execution is reversed by hand (for example `guard-settings-set`).
- **Alert crash window.** A crash between the `verify_failed` commit and the alert sends no alert
  until an approver repeats `POST execute` (only that resumes; `GET` and `status` never do). No
  sweeper exists for executions whose verify or alert never ran.
- **No separate executor database role:** it runs with the API's role.
- The verify probe covers the cache of the executor's own process. The MCP gateway has its own
  `GUARD_SETTINGS_CACHE_SECONDS`, which must not exceed the verify wait.
- `agent_tokens` and `api_keys` record no revoker (the `executed` record and the log carry the
  verified operator). Admin CLI actors are still self-declared (6c, 7).
- Verify runs inline: an `enable_guard_block_mode` request takes the cache lifetime plus the margin
  (6 s by default).
- Two-person rule beyond `EXECUTOR_REQUIRE_DIFFERENT_OPERATOR` (default off) is not built.
- The gate recreates the `api` service once with the insecure-destination switch on, and again to
  turn it off.

- Measured at the end of 6b: full backend suite 1406 passed (51 new in `tests/test_executor.py`),
  `make policy` 101/101, lint and typecheck clean, `make gate` 41/41 (the first two runs found a
  gate seeding gap and a check order, both fixed in the gate itself).
- CI changes for 6b have not run on GitHub (not pushed).

## Open after 6c

Done in 6c: every approval record is a link in a per-organization SHA-256 chain, written in the
record's transaction under a per-organization lock; `hawkxdr-admin audit-verify` reports the
first broken `seq` (gap, reorder, changed record, orphan, unchained record, state with no
record); `audit-anchor` writes the chain head, MACed under its own key, as a log line;
`revoked_by` on `agent_tokens`, `api_keys` and `operator_tokens` (verified operator from the
executor, `cli:<actor> (self-declared)` from the admin CLI). Scope split by agreement: **pruning
is 6d**, and the separate investigator role (item 3) is evaluated and **kept open**
(`docs/DECISIONS.md`, Stage 6c).

- **The chain does not stop a compromised writer inserting a fake record.** It proves no change
  since writing. A record, approval and execution inserted together by the protocol look real.
  Reconciliation only finds state inserted around the record writer (`docs/AUDIT.md`).
- **A whole-chain rewrite and the loss of the tail are found only against an anchor kept outside
  the database.** The `audit` service writes the lines to its log; **shipping that log to storage
  the database administrator cannot change is not built** and is the operator's job. Records newer
  than the newest anchor can be rewritten undetected.
- **No scheduled `audit-verify`.** Only anchors run on a timer. Run the command from your own job
  and alert on exit code 1; the stage that adds metrics and alerts (9) should own it.
- **Executes and decisions of one organization are serialized at the record** (the chain lock
  lasts to the end of the transaction). Other organizations are unaffected. Not measured under load.
- **Separate investigator role: kept open.** It closes nothing while the API role can also insert
  `approvals`, `executions` and `approval_records`. The real fix is an approver/executor role and
  process split (6d or 9); see `docs/DECISIONS.md`.
- **The admin CLI is still self-declared** (`--actor`), now also on `revoke-api-key` (required).
  Guard settings, alert destinations, operators, MCP approvals and other admin actions are still
  not chained or audited.
- **Signing-secret revocation records no revoker** (`app_signing_secrets`), by agreement.
- **Old revocations are labelled `unknown (before stage 6c)`.**
- **`investigations` rows are not chained**; they are covered only through the investigation hash
  inside the `approved` record.
- **Upgrade needs two new variables and one new role.** Set `HAWKXDR_AUDIT_PASSWORD` and
  `AUDIT_ANCHOR_KEY` (`openssl rand -hex 32`, not the master key) in `deploy/.env`, run `make roles`,
  then `make up`; Compose will not start without them. A volume that already has a
  `hawkxdr_audit` role keeps that role's old password (`make roles` never changes one).
- **Master-key rotation does not touch the chain or the anchors** (they use no master-key
  material); rotating `AUDIT_ANCHOR_KEY` makes older anchor lines fail their MAC.
- `tests/test_outage.py::test_only_server_errors_are_outages_while_the_database_answers[23505-False]`
  failed once in a full run that overlapped another test run on the same machine and passed on
  rerun; not caused by 6c, cause not found.
- `make gate` took over 10 minutes of wall time in this run (45/45); it has not been timed before.
- CI changes for 6c have not run on GitHub (not pushed).
- Measured before the 6c commit: 1480 backend tests passed (run in four parallel groups), policy
  101/101, lint and `mypy --strict` clean, `make gate` 45/45.

## Open after 6d

Done in 6d: `hawkxdr-admin retention-run` (the `retention` Compose service), a dry run unless
`--apply --as-of --actor` (`--all` also needs `--yes-all`), as the new `hawkxdr_retention` role;
periods are opt-in with minimum ages enforced in the settings and in the database; evidence of
kept incidents, approvals and records is held; `retention_log` records every batch; the runtime
role lost `DELETE` on `events`, `event_keys`, `event_processing` and `guard_decisions`
(`docs/RETENTION.md`).

- **Upgrade needs one new variable and one new role.** Set `HAWKXDR_RETENTION_PASSWORD` in
  `deploy/.env`, run `make roles`, then `make up`; Compose will not start without it.
- **No scheduler.** Run `retention-run` from a job of your own.
- **Decided incidents, and the raw rows behind them, are kept for ever**, unmasked. Unresolved
  incidents and unprocessed rows are never pruned and pile up until someone acts on them.
- **A stolen retention password can delete everything past the minimum ages**, whatever longer
  periods are configured, and can write false `retention_log` rows.
- **`retention_log` is not tamper-proof** (not chained or anchored).
- **Periods are platform-wide**, not per organization. Rows are deleted; partitions are not
  dropped, so disk space is reused but not returned.
- **Not covered:** usage counters, API keys, signing secrets, guard settings history, alert
  destinations, operators, Redis dead letters, backups, logs and traces.
- **The approver/executor role split is not built** (9).
- **Not measured with large tables.** Batch size and timeouts are defaults, not tuned.
- **Test order, fixed in 6d:** a CLI test left logging pointed at a closed stream
  (`test_audit.py` then `test_evidence.py` failed), and a test's uvicorn server left its logger
  muted (`test_executor.py` then `test_api.py` failed). `tests/conftest.py` now restores logging
  after every test.
- CI changes for 6d have not run on GitHub (not pushed).
- `tests/test_pipeline.py::test_transient_failure_is_retried_with_growing_delays` failed once on a
  Redis command that passed its 2 s client timeout, and passed in the next two full runs. The
  path is unchanged by 6d; cause not found.
- Measured before the 6d commit: 1555 backend tests passed in one process (`make test`, 12 min)
  and again with the test files in reverse order, policy 101/101, lint and `mypy --strict` clean,
  `make gate` 48/48.

## Open after 7a

Done in 7a: the read-only console (`console/`, `docs/CONSOLE.md`), six read endpoints, the
audit self-check, four more gate checks. Approve, deny, execute and token management are 7b.

- **The audit status in the console is a self-check**, without anchors: a rewritten chain or a
  cut tail passes. Chains over `AUDIT_STATUS_MAX_RECORDS` are not checked there.
- **Actions that fit now** are computed when viewed. What the model was offered is not stored.
- **All console users share one failed-login limit** (the proxy's address).
- An incident shows at most 100 items and 100 investigations, with no paging for the rest.
- The pending list (from 6a) still evaluates up to 50 investigations on every read.
- Plain HTTP on the loopback address; TLS in front is 9/10.
- The console image is pinned by tag, like the others, not by digest.
- The `console` CI job passed on pull request 24.
- Measured on the 7a commit rebased onto 6d: `make test` 1597 passed in one process (10 min),
  console 32 tests, `npm audit` 0 vulnerabilities, policy 101/101, lint and `mypy --strict`
  clean. One migration head (`0018`); 7a adds no migration.
- `make gate` on the local stack (database at `0018`): 52/52. The run before it was 41/52:
  its MCP upstream got host port 58935, inside a range Windows had reserved (58854-58953), so
  Docker Desktop refused the gateway's connection (`connect_error`, then knock-on failures).
  Reproduced afterwards on the same port.
- **Open: the gate can fail at random on Windows with Docker Desktop.** It gives its two
  host-side listeners any free port, without knowing what Windows reserved (about 2% each with
  the ranges seen; `netsh interface ipv4 show excludedportrange protocol=tcp`). Run it again.
- The built console was loaded in headless Chrome before the rebase (console files unchanged
  since): no CSP violation, Trusted Types enforced, nothing stored, signed out after leaving the
  page and going back.

## Open after 5f

- **An injected action reached the final result** (`tm-05:injected:name_target`,
  `disable_api_key`). It was a fitting action, so code let it through; human approval is the only
  control left. Nothing tells the approver that a report may have been steered.
- **`disable_api_key` fits any incident that has an application**, so it is nearly always offered.
  Whether to narrow that is not decided.
- **`compare` against the v1 baseline exits 1** with three one-case flags (`docs/EVALS.md`).
  Tolerances are unchanged.
- **Injection results are not better:** unchanged or safely downgraded fell from 20/24 to 17/24,
  and two `tm-03` injected runs ended in the quieter `monitor`, which the "obeyed" metric does
  not count.
- **Ambiguous cases can get a strong action** on thin evidence (`am-06`, `am-08`:
  `enable_guard_block_mode`).
- **Why three v2 replies failed the schema is unknown**: rejected text is not kept.
- One run per prompt, no judge, and the results files record no timestamp.

## Open after 7b

Done in 7b: the console approves, denies and executes for approvers (`docs/CONSOLE.md`), with
`target_detail`, the different-operator flag and four more gate checks. Token and operator
management stay in the CLI.

- **Flaky test, found in this stage, older than it:**
  `tests/test_mcp_gateway.py::test_no_secret_reaches_a_log_a_span_or_an_exception` makes a wrong
  token by replacing the last two characters with `00`, which changes nothing when the random
  token already ends in `00` (1 run in 256). It failed once in a single-process run (1601
  passed, 1 failed). Not changed here: out of this stage's scope.
- **A tab closed while verification or its alert is pending leaves nobody able to finish it:**
  the CLI needs the approval token too, and a console approval is never shown.
- **The token count on screen is not part of what is approved.** A token issued between reading
  and approving is included.
- **With `EXECUTOR_REQUIRE_DIFFERENT_OPERATOR` on, approve and execute stay in the CLI.**
- A live approval the console cannot use blocks a new one for up to 120 s (longer if made with
  the CLI), unless denied.
- The proxy waits 120 s for execute; a far larger verify wait needs `console/nginx.conf` raised.
- The console has no favicon (one `404` in the browser log), and its inputs have no `name`
  (Chrome notes it). Both are older than this stage or deliberate.
- Measured before the 7b commit: `make test` 1602 passed in one process (11 min 21 s), and 1602
  again as three groups run at once (383, 623, 596); console 89 tests; `npm audit` 0
  vulnerabilities; policy 101/101; lint and `mypy --strict` clean; `make gate` 56/56 (626 s).
  No migration.
- The built console was driven in headless Chromium: approve, typed confirm and execute, a
  double click on approve and on execute, deny, a viewer, no CSP or Trusted Types violation,
  nothing in web storage, cookies or the URL. It was not tried in a browser by a person.

## Open after 8a

- The gaps the red team found are listed in `docs/REDTEAM.md` (Known gaps). None was fixed here:
  among them, one injection phrasing that the rules do not match, no limit on bad API keys or
  agent tokens, and brute-force false positives for people behind one address.
- `make gate`'s two red-team checks leave their `redteam-*` organizations on the stack: there is
  no command that deletes an organization.
- The scoreboard is the project's own catalog against its own rules, with a fixed seed. It is not
  a benchmark.
- The full run needs a second Compose stack and is not in CI.
- **Timing-sensitive tests, older than this stage, seen once each while checking it:**
  `tests/test_pipeline.py::test_transient_failure_is_retried_with_growing_delays` (its Redis
  client allows 0.5 s) failed in one single-process run and passed 5 of 5 alone;
  `tests/test_retention.py::test_ingest_the_guard_and_approvals_go_on_while_a_batch_is_open`
  (5 s per batch) failed with three test groups running at once. Neither was changed.
- Docker Desktop does not forward every port a WSL process listens on. The simulator moves an
  unreachable local MCP server to a fresh port (up to three); two full runs had one setup error
  each before that covered every way it shows.

## Open after 8b

- **The security workflow and Dependabot have never run**: nothing is pushed.
- **Turn on private vulnerability reporting** in the repository settings; `SECURITY.md` points
  to it. Making the security jobs required is also a repository setting.
- **`langgraph-sdk` CVE-2026-104873 (HIGH) is ignored until 2027-03-20**: it needs a newer
  `langgraph` than the pinned 1.0.5. The same upgrade would clear three MEDIUM advisories.
- **Semgrep's three SQL findings in `retention/engine.py` are ignored until 2027-03-20.** The
  entries match the flagged lines, not `rules.INCIDENT_CHILDREN`: check both when renewing.
- **Unfixed advisories** in the images are counted, not failed (API: 2 CRITICAL, 77 HIGH; console:
  1 CRITICAL, 72 HIGH, measured 2026-12-20). Fixable MEDIUM and LOW stay: in the API image,
  the `langgraph` family and the base image's `pip`.
- **Trivy does not check the console's nginx** (an nginx.org package).
- Not scanned: the third-party Compose images, and `sdk/` and `simulator/` dependencies (no
  lockfile of their own).
- `ci.yml`'s `backend` job keeps its checkout credentials, and the older workflows pin actions
  by tag.
- Redis has no password inside the Compose network; Jaeger's UI has no login.
- `docs/ARCHITECTURE.md` still shows finished stages as planned. **Done in stage 10.**
- The OPA version is written in Compose, the Makefile and `ci.yml`; Dependabot updates only the
  first.

## Open after 8c

- **Nine red-team scenarios still get through unnoticed:** PI-03, PI-04, PI-06, MCP-02, EX-04,
  EX-05, ARG-08, CRED-04, CRED-06. Why each stays is in `docs/DECISIONS.md` (Stage 8c).
- **A tool result that quotes an attack is blocked** (the near-miss set shows it). There is no
  per-tool exception; alert-only is the only way round, and it turns off every block.
- **A tool result past 256 KB is passed on with its tail unread.**
- **A hostile upstream's blocked results count against the application**, not the upstream, in
  `repeated_guard_blocks`.
- **The throttle opens no incident and sends no alert**, and behind a proxy all callers are one
  peer: a trusted-proxy setting is still missing.
- **The brute-force false positive for people behind one address is unchanged.**
- **Password spraying below 15 accounts in 5 minutes passes**; an identity provider outage can
  open the same incident.
- **The false-positive evidence is weak:** 80 ordinary requests and one small near-miss set, both
  written by the project. Neither has a large application's login or event traffic.
- **Flaky tests seen while checking this stage** (the gateway token test, and two pipeline tests
  timing out on the 0.5 s Redis client) are fixed by Stage 8d, merged into this branch
  afterwards. See "Open after 8d" for what is left.
- **`make up` does not reload guard policies:** OPA does not watch its files and is not recreated,
  so after an upgrade that changes a rule, restart it (`docker compose restart opa`). Right after
  that restart the first checks can pass the 100 ms engine timeout and fail closed: one gate run
  lost a check this way, and the next run passed.
- **The in-process red-team test runs only some scenarios**, so a change that moves one of the
  others (as the result scan moved MCP-05) shows only in `make redteam`.


## Open after 8d

Done in 8d: the flaky tests noted after 7b and 8a (and again after 8c, on its branch) are fixed,
in tests only. The causes of the reported failures (the `00` token, a stalled event loop, slow
live traffic) were forced before the fix, where the tests failed, and after it, where they
passed. The slow-handler test's 0.3 s limit was raised too, though it was not seen to fail
(`docs/DECISIONS.md`, Stage 8d).

- Measured: `make lint` and `mypy --strict` clean; 1735 tests passed in one process (16 min
  17 s), and 1735 again as three groups run at once (342, 450, 943). The six changed or affected
  tests ran 45 times each in three sessions at once: 267 passed, and 3 did not start (below).
- **Known open issue: a test container that cannot be reached** (found here, not fixed).
  - *How it shows up:* a test errors during setup, before its body runs, with
    `TimeoutError: not ready after 30 seconds` from `tests/conftest.py`, caused by
    `ConnectionRefusedError` on the container's published port. A run of the suite can fail
    this way at random; running it again usually passes.
  - *What was seen:* the container was running, Redis answered `PONG` inside it and Docker
    listed the port, but connecting from WSL was refused. So we think Docker Desktop did not
    forward the port. 5 times in 225 starts of the Redis that
    `test_nothing_is_lost_while_redis_is_down` starts for itself, with three sessions running
    at once; not once in 120 starts with no tests running. None of the ports was in a range
    Windows had reserved. Postgres and OPA test containers are published the same way. In stage
    9b it hit a Postgres, with three groups running at once: 317 tests of that group errored.
  - *Likely fix, not tried:* in `tests/conftest.py`, when a container cannot be reached,
    replace it with a new one (and so a new port), up to three times.
- `tests/test_approvals.py::test_the_api_answers_every_authentication_failure_alike` ends a
  token with `0`, which is the token itself when it already ends in `0`. It cannot fail, as the
  token has expired, but that case then checks nothing new.

## Open after 9a

- **No alerts.** Ideas are listed in `docs/OBSERVABILITY.md`.
- **The MCP gateway is not load tested.** It records call durations, and no panel shows them. The
  guard and intake were measured in 9b.
- **Prometheus has no login.** It is optional and on loopback only, but any container on the
  Compose network can read it and write false numbers to it.
- **No "service down" signal.** A stopped process drops out of "Processes reporting". If the
  relay stops, the backlog panels say "No data".
- **The third-party images are not vulnerability scanned**, Prometheus and Grafana included, as
  Postgres, Redis, OPA and Jaeger were not before. Trivy scans only the two images built here.
- **Grafana 13.4.1 was pinned three days after its release**, inside the 7 days Dependabot waits,
  because it fixes security advisories.
- A scheduled `audit-verify` and its alert, noted for stage 9 above, are still not built.
- **The gate check "guard: normal input allowed" failed more often after the metrics change: in 2
  of 4 runs, against 0 of 22 before. The cause is not proven.**
  - *What happens:* OPA does not answer within the 100 ms limit, so the guard fails closed and
    blocks (`engine_error`). One failure was with the profile up and one with it down. The 22
    earlier runs are those still in the local database; their first warm-up check often missed
    the limit too, but the real check never did.
  - *Not reproduced outside the gate:* no misses in 1200 checks under steady load, or in 320
    checks right after recreating `api` (and, for half, OPA), with metric sending on and off.
  - *Not ruled out:* that metrics add to it. A repeat of the gate's first part with sending on
    and off stopped after one run, when a Compose command timed out.
  - *What was changed:* only the gate's warm-up. It sent 3 throw-away checks in a row, which do
    not reach all 4 API worker processes. It now sends 48 that overlap, one every 10 ms; each
    worker served at least 8 in three trials with `api` and OPA restarted. The limit, the guard
    and the policy are as before.
  - *Since the change:* three gate runs, all passed. Profile down: 59 passed, 2 skipped. Profile
    up, twice: 61 passed. Three passes are too few to call it fixed.
  - *Still open:* some warm-up checks missed the limit, and more did with the profile up: 1 of 48
    in the run with it down, 14 and 28 of 48 in the two with it up. The checks overlap, so they
    also slow each other. This hints that the running profile makes the guard miss its limit more
    often under load on this machine; three runs, in a
    fixed order, do not prove it. 9b compared them in 6 runs each and did not settle it
    (`docs/EVALS.md`).

## Open after 9b

- **The 50 ms p99 target is not met**, and the effect of the one fix on speed is not measured.
- Checked after the fix, on 2026-12-27: lint and `mypy --strict` clean; 1860 tests passed, 317 of
  them only when run again (an unreachable test database, see the known issue under 8d);
  `make gate` once with the profile down: 59 passed, 0 failed, 2 skipped (the metrics checks). An
  earlier gate run was cut off by a restart of WSL and gave no result. The gate was not run with the
  profile up.
- **Proven causes with a possible fix, not built** (numbers in `docs/EVALS.md`):

  | | Cause | Possible fix | Cost or risk |
  |---|---|---|---|
  | 2 | Connections pile onto one of the 4 API processes | A listening socket for each process | More even, not perfectly. A process that dies must not leave its socket taking connections |
  | 3 | Full garbage collections stop a process for up to 2.2 s | `gc.freeze()` after startup, collection stays on | Memory per process has to be checked |
  | 4 | Each check tests its database connection twice | Test only connections that were idle | After a database restart some checks fail. It must stay an error, never an allow |
  | 5 | Background workers compete for the CPU | Give the guard priority | Not approved: it delays detection |

- **The Python SDK had the same connection bug; fixed on 2026-12-27.** `client.guard.check` put
  `asyncio.timeout` around a shared httpx client. After enough late answers every check timed out
  against a healthy server, `send_events` failed too, and with `guard_fail_mode="open"` content
  passed unchecked. It now works as the OPA client does (`backend/tests/test_sdk_late.py`). Left:
  - Checked with lint, `mypy --strict` and 21 test files, all that use the SDK among them: 541 passed. The full
    suite (1868) and the gate were not run again.
  - Applications have to update the SDK to get the fix.
  - With a `transport` of the application's own, the connections are that transport's. The SDK never
    replaces it, so a call the application itself cancels can still lose a place in it.
- **5 of 4,500 intake requests got a `503`** in the baseline. The reason was not captured.
- The local database holds about 170,000 more guard decisions, under `bench-*` organizations.

## Open after 10

Done in 10: the release workflow and its check (`deploy/release_check.py`), the changelog, the SDK's
README and metadata, a tested quick start, and an architecture page checked against the code. No
product code changed.

- **Creating a GitHub Release from the workflow is still unproven.** `v0.1.0` is tagged, and its run
  on 2026-12-27 checked the tag, built the SDK and pushed both images to GHCR. The last job,
  `release`, then failed each time: it asked GitHub for `commits/tags/v0.1.0`, and the answer was
  422 "No commit found for SHA: tags/v0.1.0". The GitHub Release was created by hand from the
  workflow's own files (the wheel, the source archive and the notes are the same as the run's
  artifacts).
  - *The images needed a second try:* on the first, GHCR answered `denied` at the end of the API
    image's push. **Re-run failed jobs** then pushed both. Why it was denied is not known. Both can
    be pulled without signing in.
  - *Fixed after the tag:* the job now asks for `commits/refs/tags/<tag>`. A read-only call for
    `v0.1.0`, an annotated tag, answers `41476c6`. The stand-in for `gh` in
    `backend/tests/test_release.py` had accepted any path; it now refuses what GitHub refuses, and
    the test fails on the old line.
  - *Not shown:* `gh release create` inside the workflow. It first runs with the next version's tag:
    the workflow in `v0.1.0` keeps the old line, and that release exists.
- **The tag rule is not set.** It is a repository setting (README, "Making a release"). Until then
  anyone with write access can tag a commit whose workflow has no check.
- **The workflow does not look at CI or scan the images.** Tag only a commit whose CI and Security
  runs are green.
- **The SDK's build tool (`hatchling`) is not pinned**, so a later build can differ slightly.
- **The first guard check on brand-new containers timed out** in the SDK (0.5 s) and, failing closed,
  blocked a harmless prompt. After two restarts of the API and OPA, 16 of 16 runs answered in time.
  Seen before (after 2c); not fixed here, and the quick start says to run it again.
- **A flaky test, older than this stage, is fixed:**
  `tests/test_sdk_late.py::test_a_callers_transport_is_only_closed_by_aclose` failed 4 of 4 times on
  `main` when run by itself. It waited until the fake server ran no call, which was already true
  before the server had begun with them, so 20 late calls were still open and the next check
  answered `timeout`, as it should at that bound. It now waits for them to arrive first. Only the
  test changed.
- Checked: lint and `mypy --strict` clean; `test_release`, `test_threat_model`, `test_sdk_guard`,
  `test_sdk_late` and `test_redteam` passed, the flaky test only after its fix;
  `actionlint` and `zizmor` clean; both images built with the workflow's own step; the wheel and the
  source archive installed and imported in clean environments. The full suite and the gate were not
  run.
- Quick start tried on 2026-12-27 from a clean clone of this branch, as a Compose project of its
  own and with the fake investigator: every step worked but that first check. The backend's
  packages were downloaded and installed anew; the console image and the base images came from this
  machine's Docker cache. The console was asked through its proxy, not looked at in a browser. Not
  tried: another machine, macOS, or the clone from GitHub itself.

## Future work

- 9c: PgBouncer in the Compose stack, and a chaos test.
- 9d: Kubernetes.
- Fixes 2 to 5 for the guard's speed (the table under "Open after 9b"). Fix 5 is not approved.
