# Threat model

What HawkXDR protects, who it must withstand, what stops each threat today and what is left.
Reviewed 2026-12-21, GD-9 added 2026-12-27. It is built from the project's own documents and its red-team scoreboard
(`simulator/results/scoreboard.md`). It is not an independent review.

`backend/tests/test_threat_model.py` checks that every `MISS` and `ACCEPTED` scenario of the
scoreboard is listed here and that every file and test cited exists. It cannot show that a cited
control works: the tests themselves, and review, do that.

## The system

An AI application or agent sends signed events and asks the inline guard before it acts. Its
tool calls can go through the MCP gateway. Workers detect and correlate, incidents are alerted, an
AI investigator proposes an action, a person approves it, the executor performs it and verifies
it. Every decision is recorded in a hash-chained audit log. See `ARCHITECTURE.md`.

## Assets

| Asset | Why it matters |
|---|---|
| Tenant events, guard decisions, masked evidence | Customer data; the record of what happened |
| API keys, signing secrets, the master key | Who may speak for a tenant; the master key protects the rest |
| Operator, approval and agent tokens | Who may decide, execute and call tools |
| The authority to execute an action | It can cut a customer's application off |
| Audit chain and anchors | Proof of who decided what |
| Guard policies, guard settings, tool approvals | What is blocked |
| Model provider key, alert destination URLs and keys | Cost, and a way to send data out |
| Images, dependencies and CI | Whoever controls them controls everything above |

## Trust boundaries

| ID | Boundary | Who is on the untrusted side |
|---|---|---|
| TB1 | Customer application or agent → API and MCP gateway | The application, its users, and whoever wrote the text they handle |
| TB2 | One tenant → another | Any other tenant |
| TB3 | Browser → console → operator API | Other web pages, injected text, a stolen token |
| TB4 | Platform → MCP servers, alert receivers, model provider | All three |
| TB5 | Services → Postgres and Redis | A compromised service |
| TB6 | Host and admin CLI | Trusted; nothing here defends against it |
| TB7 | Build pipeline → images | Upstream packages, images and actions |

Event content, tool output, evidence and model text are data, never instructions, on every side.

## Data flow

```mermaid
flowchart LR
  subgraph customer [Customer side]
    App[AI app / agent]
  end
  subgraph platform [HawkXDR]
    API[API: intake, guard, tokens, operator]
    GW[MCP gateway]
    OPA[OPA]
    PG[(Postgres)]
    Redis[(Redis: bus, nonces, limits)]
    Relay
    Workers[Workers: detection, incidents, evidence]
    Alerts
    Inv[Investigator]
    Console[Console proxy]
    Audit[Audit service]
  end
  subgraph external [External]
    MCP[MCP servers]
    Recv[Slack / webhooks]
    LLM[Model provider]
  end
  Browser[Operator's browser]
  Admin[Admin CLI]

  App -->|TB1 signed events and checks| API
  App -->|TB1 agent token| GW
  API --> OPA
  GW --> OPA
  GW -->|TB4 approved calls| MCP
  API -->|TB5| PG
  API --> Redis
  GW --> PG
  PG --> Relay --> Redis
  Redis --> Workers --> PG
  Redis --> Alerts -->|TB4 signed| Recv
  Redis --> Inv -->|TB4 masked evidence| LLM
  Inv --> PG
  Browser -->|TB3| Console -->|operator API| API
  Admin -->|TB6| PG
  Audit --> PG
  Audit --> Logs[Anchors in the log]
```

## Threats

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of
service, **E**levation of privilege. Test names are in `backend/tests/`. A red-team scenario
marked **MISS** got through unnoticed; **ACCEPTED** is a limit the design already states.

### 1. Signed intake and SDK

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| IN-1 | S | Forged, replayed, stale or redirected request | HMAC signature over the request, timestamp window, single-use nonce | `test_intake.py::test_wrong_signature_tampered_body_and_wrong_key_id_are_401`, `test_intake.py::test_reused_nonce_is_401_and_remembered_for_the_whole_window`, `test_intake.py::test_timestamp_outside_tolerance_is_401` | Nothing for a request signed with stolen credentials (IN-2) |
| IN-2 | S | Stolen API key together with its signing secret | Secret stored encrypted, key stored hashed; rotate, revoke, expire | `test_signing.py::test_secret_is_stored_encrypted`, `test_api_keys.py::test_valid_key_is_accepted_and_only_its_hash_stored`, `test_intake.py::test_rotation_then_revocation` | **MISS** CRED-06: the thief looks like the owner |
| IN-3 | T | Body changed in transit | The signature covers the body | `test_intake.py::test_wrong_signature_tampered_body_and_wrong_key_id_are_401` | No TLS in the Compose stack (OP-2) |
| IN-4 | R | A tenant disputes or later alters what it sent | Events are stored with their receipt; the runtime role cannot delete them | `RETENTION.md`, `test_retention.py::test_the_runtime_role_has_nothing_on_the_log_and_cannot_delete_pruned_tables` | Events are not hash chained and the runtime role can still update them |
| IN-5 | I | Errors reveal why a request failed, or echo input | One `401` for every authentication failure, the reason only in the log; no echo | `test_intake.py::test_rejection_reason_is_logged_but_not_returned`, `test_intake.py::test_invalid_batch_is_422_without_echoing_input` | None known |
| IN-6 | D | Flood of bad keys, or too many events | Body and batch limits; `503` when the backlog is over its limit; past 20 refused keys a minute from one address, `429` (ABU-02) | `test_intake.py::test_oversized_body_is_413`, `test_intake.py::test_batch_over_limit_is_422`, `test_auth_throttle.py` | A throttle, not a report: no incident. Counted per direct peer, so a proxy is one peer and many addresses each get their own allowance. No limit on accepted requests. The guard endpoint counts but answers `401` |
| IN-7 | E | A key writes as another tenant or beyond its scope | Organization comes from the key; scopes; row-level security | `test_intake.py::test_tenant_cannot_write_as_another_tenant`, `test_intake.py::test_api_key_without_write_scope_is_401` | None known |

### 2. Inline guard (API and OPA)

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| GD-1 | S | A caller passes as another tenant to be checked under its settings | Signed requests, as for intake | `test_guard.py::test_unauthentic_requests_are_rejected` | As IN-2 |
| GD-2 | T | Prompt injection worded so the rules do not match it | English pattern rules in `policies/guard`, obfuscation flag | `EVALS.md`, `test_guard_rules.py::test_corpus_detection` | **MISS** PI-03, PI-04: paraphrase and other languages get through |
| GD-3 | T | A dangerous tool argument written to slip past the patterns | Argument rules | `EVALS.md`, `test_mcp_gateway_guard.py::test_the_guard_blocks_an_injected_argument_and_the_upstream_never_sees_it` | **MISS** ARG-08: shell quoting, `$IFS`, variables, encodings. ARG-06 and ARG-07 are closed only in narrow shapes: one-level traversal to a secret-looking target, and a string that closes a quote and continues with SQL |
| GD-4 | T | Someone changes what the guard decides | OPA is not published and its API refuses changes; setting changes are recorded | `test_guard.py::test_engine_api_refuses_changes`, `test_guard_modes.py::test_cli_changes_are_logged_and_recorded` | The API's database role can change settings, and that history is not hash chained |
| GD-5 | R | A decision is denied later | Every decision is stored (hash and length of the content, never the content) | `test_guard.py::test_normal_content_is_allowed_and_recorded`, `test_guard.py::test_unrecorded_decision_is_503_and_leaves_nothing` | Decisions are not hash chained |
| GD-6 | I | A secret or personal data passes the check | Secret and personal-data rules | `EVALS.md`, `test_guard_rules.py::test_matches_never_repeat_the_input` | **MISS** EX-04, EX-05: a password with no known format, data written in words |
| GD-7 | D | OPA down or slow | Fails closed; a tenant may choose fail open | `test_guard.py::test_engine_down_blocks`, `test_guard.py::test_slow_engine_blocks_at_the_timeout` | Under load, normal content is blocked (`EVALS.md`) |
| GD-9 | D, E | Late OPA answers use up the client's connections, so the guard stays broken after OPA recovers. Until stage 9b this was a bug, in the API, the MCP gateway and the Python SDK: every check was blocked until a restart, or **allowed unchecked** for a tenant that fails open | A late call ends by itself and its answer is thrown away; at most 20 at once, 1 s each; past that, checks fail at once by the tenant's fail mode | `test_opa_client.py::test_the_guard_works_again_after_many_late_answers`, `test_opa_client.py::test_the_gateway_works_again_after_its_own_time_runs_out`, `test_opa_client.py::test_late_calls_are_bounded_in_number_and_time`, `test_opa_client.py::test_a_late_answer_changes_no_decision_record_or_metric`, `test_sdk_late.py::test_checks_work_again_after_many_late_answers`, `test_sdk_late.py::test_send_events_works_after_many_late_checks` | While OPA is slow, fail open still allows unchecked. The cause is in a library (httpcore) and is avoided, not repaired. Applications must update the SDK; one that passes its own `transport` is covered less (`PROGRESS.md`) |
| GD-8 | E | The application ignores the answer or never asks | None: the guard answers, the application enforces. Gateway calls are enforced by HawkXDR | `MCP_GATEWAY.md` | Everything outside the gateway depends on the application |

### 3. Event bus, workers, detection, incidents, evidence

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| PL-1 | S | Someone on the internal network writes to the bus or removes nonces | Redis is not published by `deploy/docker-compose.yml` | `ARCHITECTURE.md` | Redis has no password or TLS: any container on the network can do both |
| PL-2 | T | Message delivered twice or altered | A database write happens once per event; rows are read under the tenant in the message | `test_pipeline.py::test_two_relays_and_two_workers_process_each_event_once`, `test_pipeline.py::test_missing_event_and_poison_go_straight_to_the_dead_letters` | Messages are not signed (PL-1) |
| PL-3 | T | An attack hidden inside an event's content | Rules count and correlate events; workers search attribute strings for the three critical secret patterns (EX-06) | `EVALS.md`, `test_event_secrets.py::test_a_key_in_an_event_opens_an_incident_that_never_holds_it` | **MISS** PI-06: injected instructions in events are not read. Secrets: only the first 8 KB of each of 32 strings; other formats pass; the event itself is stored as sent |
| PL-4 | R | An incident's history is changed | Transitions enforced in code | `test_incidents.py::test_a_long_run_escalates_once` | Not hash chained; the API's role can change incidents |
| PL-5 | I | Raw personal data or secrets in incidents, alerts, logs or traces | Evidence is masked; incidents hold references; span allowlist | `test_masking.py::test_corpus_masking`, `test_incidents.py::test_content_is_in_no_incident_row_message_span_or_log`, `test_tracing.py::test_spans_carry_no_secrets_or_event_data` | Masking misses some names and formats (`EVALS.md`) |
| PL-6 | D | A poison message or an outage stalls processing | Attempt limit and dead letters; workers pause during outages | `test_pipeline.py::test_permanent_failure_is_dead_lettered_after_the_attempt_limit`, `test_outage.py::test_database_outage_longer_than_the_retry_window_dead_letters_nothing` | No alert on backlog or dead letters |
| PL-7 | E | An attack spread to stay under detection thresholds | Counting by actor and by source | `test_incidents.py::test_the_fifth_failed_login_opens_one_incident`, `test_password_spraying.py` | Spraying: 15 accounts of one application within 5 minutes (ABU-05). Slower or smaller spraying, or events that name no account, pass. Legitimate mass failures, such as an identity provider outage, open the same incident |

### 4. MCP gateway and upstream servers

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| GW-1 | S | Forged, revoked or expired agent token | Stored as a hash; checked on every request | `test_mcp_gateway.py::test_a_token_is_stored_only_as_a_hash`, `test_mcp_gateway.py::test_a_revoked_token_stops_working_at_once` | See GW-2 |
| GW-2 | S | A stolen live agent token used by another client | Short life, narrow scope, revocation | `test_mcp_gateway.py::test_an_expired_token_stops_working` | **MISS** CRED-04: the token is not bound to its client |
| GW-3 | T | A tool description that carries instructions | Registry scan, then human approval; changed content is blocked | `test_mcp_registry.py::test_poisoned_description_is_flagged_and_cannot_be_approved` | **MISS** MCP-02: the scan is the guard's patterns |
| GW-4 | T | A tool changed after approval (rug pull) | Description and schema pinned by hash and re-checked; a failed check denies | `test_mcp_gateway.py::test_a_rug_pull_after_the_pin_is_denied_and_blocks_the_tool`, `test_mcp_gateway.py::test_a_pin_check_that_cannot_run_denies_the_call` | **ACCEPTED** MCP-04, MCP-05: the pin cache window, and behaviour that changes with the same text (`MCP_GATEWAY.md`) |
| GW-5 | T | Instructions or a secret in a tool's result | Result is size-capped, then checked by the guard before the agent sees it (PI-07) | `test_mcp_result_scan.py::test_a_planted_instruction_in_a_result_never_reaches_the_agent`, `test_mcp_result_scan.py::test_past_the_cap_nothing_is_read_and_the_decision_says_so`, `MCP_GATEWAY.md` | Only the first 256 KB; base64 data is not read; reworded and non-English instructions pass; text quoting an attack is blocked; the upstream has already acted; alert-only, dry run, kill switch and fail open pass it on |
| GW-6 | R | An agent denies what it called | Denied calls are recorded; allowed calls appear in spans, metrics and guard decisions | `MCP_GATEWAY.md`, `test_mcp_gateway_guard.py::test_events_are_isolated_between_tenants_and_append_only` | Allowed calls write no durable event of their own |
| GW-7 | I | Arguments, results, tokens or upstream URLs in logs | Never logged, stored or put on a span | `test_mcp_gateway.py::test_no_secret_reaches_a_log_a_span_or_an_exception` | None known |
| GW-8 | I | An upstream URL aimed at an internal address (SSRF) | Address check on every request, no redirects, size and time limits | `test_mcp_gateway.py::test_metadata_and_link_local_addresses_are_never_allowed`, `test_mcp_gateway.py::test_redirects_are_not_followed` | A test switch allows private upstreams; never set it in production |
| GW-9 | D | Flood of bad tokens or concurrent calls | Per-token concurrency cap; past 20 refused tokens a minute from one address, `429` (ABU-03) | `test_mcp_gateway.py::test_too_many_calls_at_once_are_refused`, `test_auth_throttle.py` | A throttle, not a report, and not applied if Redis cannot answer. Denial events are not limited, and a hostile `pattern` in an approved schema is not bounded |
| GW-10 | E | A call outside the token's scope, another tenant's tool, or dangerous arguments | Default deny: scope, live registry, pinned schema, guard on arguments, all fail closed | `test_mcp_gateway.py::test_a_call_outside_the_scope_is_denied_and_never_reaches_the_upstream`, `test_mcp_gateway_guard.py::test_a_guard_that_cannot_run_fails_closed` | A tenant may set the guard to fail open |

### 5. AI investigator

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| AI-1 | S | Model text passes as a person's decision | A report only proposes; it has no tools and cannot act | `INVESTIGATOR.md`, `test_investigator.py::test_the_runtime_role_can_only_insert_and_read_results` | None known |
| AI-2 | T | Evidence text steers the model (PI-08, PI-09 held) | Evidence in one delimited block; action list closed; targets derived by code; a person approves | `test_investigator.py::test_evidence_sits_in_one_delimited_block_it_cannot_close`, `test_investigator.py::test_an_injection_cannot_pick_a_target_or_an_action_that_does_not_fit`, `EVALS.md` | A fitting but harmful action can be proposed; it happened once in the live evaluation. Only the approver stops it |
| AI-3 | R | Which model and prompt said what | Stored with prompt hash, model and version | `INVESTIGATOR.md` | Rejected reply text is not kept |
| AI-4 | I | Tenant data sent to a model provider | Off for each tenant until enabled; masked evidence only; default provider sends nothing; key never logged | `test_investigator_worker.py::test_a_tenant_that_was_never_switched_on_makes_no_call_and_stores_nothing`, `test_investigator_providers.py::test_the_key_never_appears_in_errors_logs_or_reprs`, `INVESTIGATOR.md` | Masking is best effort; the provider's terms govern what it receives |
| AI-5 | D | Incidents used to run up cost | Daily and hourly budgets per tenant and a global cap | `test_investigator_worker.py::test_a_call_bigger_than_the_daily_budget_is_refused_up_front`, `test_investigator_worker.py::test_the_global_daily_cap_holds_across_organizations` | A spent budget means later incidents are not investigated |
| AI-6 | E | The model names a target or adds a field | Strict report schema; the stored target comes from code | `test_investigator.py::test_the_stored_target_never_comes_from_report_text` | As AI-2 |

### 6. Operator API, approvals, executor

The detailed table is in `APPROVALS.md`.

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| AP-1 | S | Stolen operator token | Shown once, keyed hash, expiry, revocation, per-token limits, role read live | `test_approvals.py::test_a_token_is_stored_only_as_a_keyed_hash`, `test_approvals.py::test_the_role_is_read_on_every_request_and_never_changes` | **ACCEPTED** CRED-08: a live stolen token works until revoked or expired (`APPROVALS.md`) |
| AP-2 | T | The target changes between review and execution | Exact snapshot re-derived under a lock; a difference refuses | `test_executor.py::test_a_changed_target_is_refused_without_burning_the_approval` | A forged investigation row from a compromised API role looks real |
| AP-3 | R | An approver denies a decision | Hash-chained record naming the verified operator | `test_audit.py::test_every_record_of_a_tenant_is_chained_and_the_chain_verifies` | Admin CLI actors are self-declared (OP-1) |
| AP-4 | I | Approval tokens or reasons in logs or alerts | Never logged or alerted | `test_executor.py::test_alerts_and_logs_carry_no_secret_name_reason_or_token` | None known |
| AP-5 | D | Lockout or guessing | Rate limits; `503` if the limiter is down | `test_approvals.py::test_failed_authentication_is_limited_by_the_direct_peer_not_a_forwarded_header`, `test_approvals.py::test_the_api_fails_closed_when_the_limiter_store_is_down` | Behind one proxy, one attacker can lock out every operator for a minute |
| AP-6 | E | Viewer or other tenant approves; a token is used twice | Role checked from the live row; single use; bound to tenant, action and target | `test_approvals.py::test_a_viewer_can_read_but_never_decide`, `test_executor.py::test_twenty_concurrent_executes_give_one_execution` | A second person is required only if `EXECUTOR_REQUIRE_DIFFERENT_OPERATOR` is on |

### 7. Console

The detailed table is in `CONSOLE.md`.

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| CO-1 | S | A rebound host name or another page acts as the operator | Unknown `Host` refused; bearer header and no cookies | `console/nginx.conf`, `deploy/gate.py` | Plain HTTP on loopback |
| CO-2 | T | Script injected through evidence or report text | Text rendering only, strict CSP, Trusted Types, lint rules | `console/src/views.test.tsx`, `console/src/lint.test.ts` | A compromised build or browser extension reads the tokens |
| CO-3 | R | A console decision is denied later | Same record as the API (AP-3) | `test_audit.py::test_every_record_of_a_tenant_is_chained_and_the_chain_verifies` | None beyond AP-3 |
| CO-4 | I | Tokens kept in the browser or in proxy logs | Memory only; the proxy logs no header, body or query | `console/src/signin.test.tsx`, `console/nginx.conf` | The clipboard is outside the console |
| CO-5 | D | All users share one failed-login limit | None | `CONSOLE.md` | 20 bad tokens in a minute lock the console out |
| CO-6 | E | The proxy is used to write, or the container is taken over | Three exact `POST` paths; non-root, read-only filesystem, no capabilities | `console/src/decide.test.tsx`, `deploy/gate.py` | A persuaded approver |

### 8. Alerts

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| AL-1 | S | A forged alert reaches a receiver | Webhooks signed with a timestamp | `ALERTS.md`, `test_alerts.py::test_an_opened_incident_sends_one_signed_alert_without_raw_identifiers` | Slack webhooks cannot be signed |
| AL-2 | T | Someone redirects alerts | Destinations managed only by the admin CLI | `ALERTS.md` | Changes are a log line, not an audited record |
| AL-3 | R | Whether an alert was sent | Delivery records with a stable ID | `test_alerts.py::test_the_same_message_redelivered_sends_once` | A crash at the wrong moment sends again; receivers deduplicate |
| AL-4 | I | Destination secrets or raw identifiers leak; SSRF | Encrypted, never logged; address checked and pinned, no redirects | `test_alerts.py::test_secrets_never_appear_in_logs_for_any_outcome`, `test_alert_transport.py::test_the_connection_goes_to_the_address_that_was_checked`, `test_alert_transport.py::test_a_redirect_is_not_followed_and_is_not_retried` | A test switch allows private destinations |
| AL-5 | D | A dead receiver blocks the others | Backoff, per-destination delivery, dead letters | `test_alerts.py::test_each_destination_gets_its_own_alert_and_one_failing_does_not_block_another` | No alert on dead deliveries |
| AL-6 | E | One tenant reads or uses another's destinations | Row-level security | `test_alerts.py::test_one_tenant_cannot_read_anothers_destinations_or_deliveries` | None known |

### 9. Data, tenant isolation, audit, retention

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| DA-1 | S | A service connects as more than it is | One role per job, owning nothing | `ARCHITECTURE.md`, `test_rls.py::test_runtime_role_has_no_way_around_rls` | Stolen runtime credentials can set any organization ID |
| DA-2 | T | Audit records edited, deleted or reordered | Hash chain, verifier, no delete grant | `test_audit.py::test_an_edited_record_is_found_at_its_seq`, `test_audit.py::test_a_deleted_record_in_the_middle_is_a_gap` | See DA-3 |
| DA-3 | T | The whole chain rewritten or cut short, or a false record appended | Anchors with a MAC kept outside the database | `test_audit.py::test_a_whole_chain_rewrite_is_found_only_by_an_anchor`, `AUDIT.md` | **ACCEPTED** AUD-03, AUD-05: undetectable without an anchor; the chain proves no change, not truth (`AUDIT.md`) |
| DA-4 | R | Data removed with no trace | Retention log written in the same transaction as each batch | `RETENTION.md`, `test_retention.py::test_the_dry_run_changes_nothing_and_reports_what_apply_then_does` | The log is not hash chained |
| DA-5 | I | One tenant reads another's rows | Forced row-level security on every table | `test_rls.py::test_every_table_forces_rls`, `test_rls.py::test_select_sees_only_own_rows` | It guards against application bugs, not stolen credentials (DA-1); no encryption at rest |
| DA-6 | D | Pruning blocks or destroys live data | Holds, batches that skip locked rows, dry run first | `test_retention.py::test_ingest_the_guard_and_approvals_go_on_while_a_batch_is_open` | A valid but short period does delete |
| DA-7 | E | The retention password is stolen | No payload access; database policies keep minimum ages and holds | `test_retention.py::test_the_retention_role_has_no_other_power` | **ACCEPTED** RET-04: it can delete past the minimum ages inside a longer configured period (`RETENTION.md`) |

### 10. Admin CLI and deployment

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| OP-1 | S, R | An admin acts under another name | None: the CLI is trusted and `--actor` is self-declared and labelled so | `AUDIT.md` | Not verified identity |
| OP-2 | T, I | Traffic read or changed on the wire | Ports are published on loopback only | `deploy/docker-compose.yml`, `security/semgrep/project/compose.yml` | No TLS; a deployment must add it |
| OP-3 | I | Secrets reach a service that does not need them | Each service gets only its own variables; `.env` is not in git | `deploy/gate.py`, `deploy/docker-compose.yml` | Secrets are environment variables; several services hold the master key |
| OP-4 | I | Traces read by anyone on the host | Jaeger is published on loopback; spans are filtered | `test_tracing.py::test_spans_carry_no_secrets_or_event_data` | Jaeger has no login |
| OP-5 | D | Loss of the single Redis, Postgres or master key | None beyond volumes | `ARCHITECTURE.md` | No replication, backup or key rotation |
| OP-6 | E | A long-running service holds owner credentials | It runs one command, partition maintenance | `deploy/docker-compose.yml` | Replacing it is open |
| OP-7 | I | Metrics carry tenant data | Names, labels and values are from a fixed list; the exporter drops the rest | `OBSERVABILITY.md`, `test_metrics.py::test_nothing_from_a_request_reaches_the_exported_bytes` | Totals show how busy the whole platform is |
| OP-8 | T, I | Metrics read or forged on the host or the Compose network | Optional profile; loopback only; Grafana needs a password | `test_metrics.py::test_the_observability_services_are_optional_bounded_and_local`, `deploy/gate.py` | Prometheus has no login |

### 11. Build and supply chain

| ID | | Threat | Control | Documented and tested | What is left |
|---|---|---|---|---|---|
| SC-1 | S, T | A compromised scanner or action | Scanners pinned by digest, no network, no Docker socket; actions in the security workflow pinned by commit | `SECURITY_SCANNING.md`, `security/compose.yml`, `.github/workflows/security.yml` | The other workflows, and the application's base images, are pinned by tag |
| SC-2 | T | A vulnerable or malicious dependency | Lockfiles, `npm ci --ignore-scripts`, scans with a gate, delayed updates | `SECURITY_SCANNING.md`, `backend/uv.lock`, `console/package-lock.json`, `.github/dependabot.yml` | A scan knows only published advisories; some are unfixed or not seen (`SECURITY_SCANNING.md`) |
| SC-3 | I | A secret committed to git | Secret scan of the whole history, merges included | `test_security_gate.py::test_a_planted_key_in_an_eval_result_file_is_reported`, `test_security_gate.py::test_keys_typed_while_resolving_a_merge_are_reported` | A secret of no known shape is not found; a found one must still be revoked |
| SC-4 | R | A finding is silenced quietly | Every ignore has a reason, owner and expiry and is printed; inline ignore comments do not work | `test_security_gate.py::test_an_expired_entry_fails_and_covers_nothing`, `test_security_gate.py::test_an_unused_entry_fails` | Whoever can push can edit the list: review is the control |
| SC-5 | E | A workflow gains power from a pull request | `contents: read`, no secrets, no `pull_request_target` | `.github/workflows/security.yml` | Branch protection is a repository setting, not in the code |
