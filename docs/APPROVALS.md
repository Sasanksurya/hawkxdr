# Operators, approvals, execution and verification (Stages 6a and 6b)

AI investigates, policy blocks, **a human approves**, the system acts and proves it worked. This
stage builds the human step: verified operators, and an approval that issues a single-use token
bound to one investigation, one action and one target. **Nothing here executes anything.** The
executor and the verify step are 6b; the hash-chained audit log is 6c and is written (see
`docs/AUDIT.md`). 6a is built so they plug in without changing it (see "What 6b and 6c rely on").

## Operators

- An operator belongs to **one organization** and has a **role that never changes**: `viewer`
  (read) or `approver` (read and decide). To change a role, add another operator and disable the
  old one.
- The admin CLI manages them (self-declared `--actor`, recorded as `created_by`; this is the
  admin boundary and is still not verified, see "Open"):

  ```bash
  hawkxdr-admin operator-add --org-id ... --name sam --role approver --actor root
  hawkxdr-admin operator-token-issue --org-id ... --operator-id ... --actor root [--ttl-seconds N]
  hawkxdr-admin operator-token-list|operator-token-revoke|operator-disable|operator-list
  ```

- A token is `hxo_<org>_<prefix>_<secret>` (256 random bits), shown **once**. Only
  `HMAC-SHA256` under a key derived (HKDF) from the master key is stored, a different key per
  kind of token and per organization. A life beyond `OPERATOR_TOKEN_MAX_TTL_SECONDS` (default 8 h,
  maximum 7 days) is **refused**, not shortened. Expiry is judged by the database clock.
- Every request reads the operator's role and disabled flag again, so disabling or revoking takes
  effect at once. Any failure to authenticate is the same `401` (malformed, unknown, expired,
  revoked, disabled operator).

## The operator API and CLI

Authenticated by `Authorization: Bearer hxo_...`. The organization comes **only from the verified
token**, never from a path or body, and row-level security applies as everywhere else.

| Endpoint | Role | Does |
|---|---|---|
| `GET /v1/operator/approvals/pending` | viewer, approver | Undecided investigations of the four actions, newest first, each with `reason_code` |
| `GET /v1/operator/investigations/{id}` | viewer, approver | One investigation: `investigation_hash`, `reason_code`, `candidates`, the report (untrusted), decision history |
| `POST /v1/operator/investigations/{id}/approve` | approver | Issues the approval token (once) |
| `POST /v1/operator/investigations/{id}/deny` | approver | Final denial; revokes an unused approval |

`hawkxdr-operator pending | show ID | approve ID --investigation-hash H [--target-id ID] [--ttl-seconds N]
[--reason T] | deny ID [--reason T]`. It is an HTTP client (no database access), has **no
`--actor`**, reads the token from the environment variable whose *name* is given
(`--token-env`, default `HAWKXDR_OPERATOR_TOKEN`), refuses a non-HTTPS API address other than
localhost, follows no redirects and uses no proxy. Output is JSON with non-ASCII escaped.

The console (`docs/CONSOLE.md`) uses the same endpoints. `GET /v1/operator/me` says
`execute_requires_different_operator`, and an investigation carries `target_detail` (the target's
name and how many things it would change): names and counts only.

Responses are `Cache-Control: no-store`. Refusals carry a closed reason code: 403 `forbidden`,
404 `not_found`, 422 for wrong input (`ttl_out_of_range`, `reason_invalid`, `target_required`,
`target_not_a_candidate`, `target_not_allowed`), 409 for the state of the investigation (below).

### Rate limits

Redis fixed windows. Intake, token issue and the MCP gateway throttle refused credentials only
(`AUTH_FAILED_RATE_PER_MINUTE`); they have no limit on accepted requests. Per operator
token and minute: 120 reads, 10 decisions. Failed authentications: 20 per minute **per direct peer
address**. `X-Forwarded-For` is never trusted (a client could choose it), so behind a shared proxy
all operators share one peer address and **one attacker can lock every operator out by failing 20
times** (they get `429`, never a login). Fixing it needs a trusted-proxy setting (9/10). If Redis
cannot answer, the answer is `503` (fail closed).

## What can be approved

Only `revoke_agent_tokens`, `block_mcp_tool`, `disable_api_key`, `enable_guard_block_mode`.
`no_action`, `monitor` and `escalate_to_human` are never executable, in code and in a database
`CHECK`.

An investigation is approvable only if **all** hold. Otherwise `show` and `pending` give the
reason code, in this order:

| `reason_code` | Meaning |
|---|---|
| `not_executable` | the action is one of the three that never runs |
| `incident_resolved` | the incident is closed |
| `stale_prompt` | the investigation is not from the **current prompt version** |
| `stale_severity` | the incident's severity is not the one investigated (it rose) |
| `investigation_rejected` | the model's reply was rejected; there is no report to approve |
| `denied`, `already_executed`, `approval_active` | already decided (see below) |
| `no_longer_fits` | the code rule that chose the action no longer holds (a token gone, block mode already on...) |
| `target_changed` | the target the code derives now is not the one stored |
| `no_candidates` | `disable_api_key` and the application has no active key |
| `approvable` | none of the above |

**A prompt release makes every pending investigation un-approvable (`stale_prompt`) until the
incident is investigated again with the new prompt.** This is deliberate: an approver must not
approve a conclusion made by a prompt the platform no longer runs. It fails closed, and costs a
re-investigation after each prompt release.

## Approving

`approve` takes the `investigation_hash` that `show` printed. The hash covers the investigation's
ID, action, target, severity and prompt; a different one (`investigation_changed`) means what the
approver reviewed is not what is stored. Then, in one transaction that holds the **incident's row
lock**:

1. The operator and token are checked again, and the role must be `approver`.
2. Staleness (above), re-evaluated on the locked incident.
3. The target is **re-derived by the investigator's own code** (`actions.fit`), never copied from
   the investigation row. It must still fit and equal the stored target.
   For `disable_api_key` the approver **picks** `--target-id` from a code-built candidate list (the
   active API keys of the incident's own application); a value outside it is refused.
4. The live state is snapshotted (`actions.snapshot_for`) and hashed. For `app_tokens` it is the
   **exact set of active agent-token IDs at that moment**.
5. The approval is inserted and an `approved` record is appended.

One decision per investigation at a time: an approval that is still live or was used blocks
another (`approval_active`, `already_executed`); an expired one is replaced by a new approval; a
denial is final (`denied`).

The **approval token** is `hxp_<org>_<prefix>_<secret>`; only a keyed hash is stored. Its life is
the approver's `--ttl-seconds` or `APPROVAL_TOKEN_DEFAULT_TTL_SECONDS` (10 min), at most
`APPROVAL_TOKEN_MAX_TTL_SECONDS` (1 h); longer is **refused**. Expiry is the database clock.

## Consuming (called by the executor, 6b)

```python
await consume(factory, hasher, operator, raw_token, investigation_id=..., action=..., target=...,
              snapshot_sha256=...)
```

One conditional `UPDATE ... RETURNING`. It matches only if **all** are true: the token's hash, the
organization, investigation, action, target and **snapshot hash** are exactly those approved; the
approval is `active` and not expired (`clock_timestamp()`); and `operator` is **right now** an
enabled `approver` of the same organization holding an unexpired, unrevoked token. Otherwise
`ApprovalRefused("refused")`, one answer for every cause, and **the approval is left unused**.
Success writes a `consumed` record naming the verified consumer in the same transaction.

So **a stolen approval token alone is useless**: using it needs a live approver's operator token
of the same organization as well.

### The one rule for the target changing (TOCTOU)

The executor (6b) **re-derives the snapshot** with `actions.snapshot_for` (the same code
approval used) and passes its hash. Any difference from the approved one refuses **without burning
the approval**. For `app_tokens`: a token added, revoked or expired since approval changes the
set, so the executor cannot proceed and **a new approval is needed**. The approved set is exact;
tokens issued after approval are not part of it and are not covered.

`consume` does not re-check staleness: it proves "this human approved exactly this, and it is
unchanged". Whether to still act after a severity rise is 6b's policy.

## Executing (6b)

An approver executes an approved action with **two credentials**: their own operator token and the
approval token. Both are checked again, live, in the execution.

```
POST /v1/operator/approvals/{approval_id}/execute     {"approval_token": "hxp_..."}   (approver)
GET  /v1/operator/approvals/{approval_id}/execution                                  (viewer or approver)
hawkxdr-operator execute APPROVAL_ID --approval-token-env NAME [--token-env NAME]
hawkxdr-operator status  APPROVAL_ID
```

The CLI takes the **name** of an environment variable for each token and never a token on the
command line (a name that looks like a token is refused). Same authentication, roles and rate
limits as 6a: `execute` counts in the decision bucket (10 a minute), `GET` in the read bucket.
Before the approval token's hash has matched, every refusal is the one answer `refused`; the
distinct codes (`target_changed`, `stale_*`, `same_operator`) appear only to a caller who held the
token. An expired or used approval answers `refused`.

### One transaction

In **one** database transaction, under the incident's row lock and then the approval's:

1. the operator is a live approver of the organization;
2. the approval is active and unexpired, and the incident is not stale (`staleness()` is run
   again here: a severity rise or a resolve since approval refuses, without burning);
3. the snapshot is **re-derived** with `actions.snapshot_for` and compared with the approved one;
4. `consume_in` burns the approval (the same conditional `UPDATE` as 6a, with the fresh hash);
5. the action is performed by the **same service functions the admin CLI uses**, joined to this
   session (`tokens.revoke_in`, `registry.block_in`, `service.revoke_api_key_in`,
   `guard_settings.change_in`), with the verified operator as the actor
   (`operator:<name> (<operator_id>)`);
6. the `executions` row and the `executed` record are written (`records.append`).

**Any failure rolls back all of it**, including the burn: a crash or an error between consume and
the action leaves the approval unused and the target untouched (tested by forcing a failure after
consume, in both the action and the record). A rolled-back attempt writes no record, only a log
line. Nothing runs outside this transaction.

### Idempotent

`executions` has `UNIQUE (org_id, approval_id)`. A second `execute` of the same approval (a replay,
or 20 concurrent calls) takes the row locks in turn and **returns the first execution's result**
with `"replayed": true`. 20 concurrent executes give exactly one execution and one `executed`
record.

**An already-reached state is a recorded no-op, not an error.** One function,
`actions.execution_plan`, decides from the fresh snapshot, inside the locked transaction:

| Plan | When | Effect |
|---|---|---|
| `apply` | the approved snapshot hash equals the fresh one | act |
| `noop_already_reached` | the goal already holds in the fresh snapshot (tokens already revoked, key already disabled, tool already blocked, guard already in block mode with `dry_run` off) | burn the approval and record `outcome: noop_already_reached`; **nothing is written to the target tables** (tested per action) |
| `target_changed` | anything else differs | refused, **approval not burned** |

Only for a no-op does `consume_in` skip the snapshot clause (`snapshot_sha256=None`); every other
consume condition still applies.

### What `enable_guard_block_mode` changes

It sets **`enforcement = block` and `dry_run = false`**, because a tenant in a dry run still allows
everything and "block mode" would otherwise verify as not blocking. **`kill_switch` and `fail_mode`
are never touched.** `show` prints this (`will_change`: table, `sets`, `untouched`), the `executed`
record's `detail` states it, and the result lists which fields actually changed. If the kill switch
is on, the action still succeeds and **verification fails** (`kill_switch_on`) and alerts, which is
the honest answer: the guard is not enforcing.

### Optional: a different operator

`EXECUTOR_REQUIRE_DIFFERENT_OPERATOR=true` refuses an execution by the operator who approved
(`same_operator`, approval not burned). Off by default: with one approver per organization it would
make execution impossible. The two-person rule beyond this is not built.

## Verifying (6b)

After the execution **commits**, in a **new session**, the executor checks the effect **at the
enforcement point**, not in the table it just wrote:

| Action | Check | Cache in front of it | Wait |
|---|---|---|---|
| `revoke_agent_tokens` | no approved token ID is still active, by the same `tokens.active_clause` that `authenticate` uses | none (`authenticate` reads the database on every call) | 0 |
| `block_mcp_tool` | the gateway's own `decide()` over `load_app_registry` refuses the tool | none (the registry is read on every call) | 0 |
| `disable_api_key` | the same `active_key_clause` that `find_api_key` uses finds no active key | none | 0 |
| `enable_guard_block_mode` | a probe through `Guard.evaluate` (the real, cached settings resolver and OPA; records nothing) blocks a known injection | `CachedTenantSettings`, **`GUARD_SETTINGS_CACHE_SECONDS`** (default 5 s, maximum 300), per process, in the API and in the MCP gateway | cache lifetime + `EXECUTOR_VERIFY_MARGIN_SECONDS`, at most `EXECUTOR_VERIFY_MAX_WAIT_SECONDS` |

The settings validator refuses a start where the maximum wait is shorter than the cache lifetime
plus the margin. The wait is bounded and a stale cache can only make verification **fail**, never
pass falsely: the probe reads through the same cached resolver the guard uses, after waiting out
its lifetime. Results are appended as `verify_passed` or `verify_failed` records with closed
codes (`kill_switch_on`, `dry_run_on`, `not_enforcing`, `not_blocked`, `probe_unavailable`, ...).
A probe that cannot run is `verify_failed`, never a pass.

**Verify runs inline in the execute request**, so the guard case takes up to the wait. A repeated
`POST execute` for an execution with no verify record **resumes** it (one verify record per
execution, by a unique index; concurrent resumes give one).

### On `verify_failed`

An alert is sent through the **existing alert destinations** (`alert_destinations`, encrypted URLs,
the SSRF-guarded transport, retries; `min_severity` is ignored because a failed fix is always
worth a message). The payload holds IDs and closed codes only: no token, no URL, no model or
evidence text. The delivery ID is the execution ID, so a receiver can drop a duplicate. With no
destination, the result is an `alert_failed` record with `no_destination`. **A failed verify never
re-runs the action.**

### Reads never act

`GET .../execution` and `hawkxdr-operator status` are **strictly read-only**: they never verify and
never send an alert. Only `POST execute` by an approver resumes an unfinished verify or alert.

## Execution records

`approval_records` gains `executed`, `verify_passed`, `verify_failed`, `alert_sent`, `alert_failed`
(`schema_version` 2 for these; they carry `execution_id`, `outcome` and `detail` in the hash). All
go through `records.append`, where 6c chains them. `executed` and the verify
and alert records name the verified operator or the closed outcome, never free text.

## Records

`approval_records` is append-only (no `UPDATE`, no `DELETE`), written only through
`records.append`, in the transaction of what it records: `approved`, `denied`, `consumed`. Each has
the verified operator's ID, name and role **at that time**, the investigation, action, target,
snapshot hash, the investigation hash, an optional `reason`, `schema_version`, a `content_hash`
(SHA-256 of canonical JSON, reproducible from the row) and a per-table `seq`. Since 6c every record is also a link in the organization's hash chain, written in the same transaction (`docs/AUDIT.md`). **No model text is
ever copied into a record.**

## Threat model

| Threat | Defence | Residual |
|---|---|---|
| **Replay** of an approval token | Single use by one conditional `UPDATE`; short expiry; bound to org, investigation, action, target and snapshot; **consume also needs an authenticated approver of the same organization** | none beyond the next row |
| **Approval token theft** | The token alone cannot be consumed (needs a live approver's operator token); useless for any other investigation, action, target or organization; dies on first use or within 1 h; stored only as a keyed hash | an attacker holding **both** an approver's operator token and the approval token (within the window) |
| **Operator token theft** | Shown once; keyed hash at rest; expiry (8 h default, 7 d max); revocation; per-token rate limits; role read live; approving also needs the reviewed hash and, for `disable_api_key`, a code-built candidate | A stolen live token works until revoked or expired. TLS is terminated in front (open, 9/10) |
| **Leakage in logs** | Tokens, report text and reasons are never logged or put on spans; the access log has method, path and status only; token responses are `no-store`; a canary test searches logs and output | An operator pasting a token into a shell argument (the CLI takes only a variable *name*) |
| **Expiry** | Database clock only; a longer life than the maximum is refused; consume checks `clock_timestamp()` | none |
| **Cross-tenant approval** | The organization comes only from the verified token; RLS; composite foreign keys; `org_id` in the consume condition; a stranger gets `404` | none expected |
| **A viewer approves** | Role checked in the handler **and** again, from the live row, in the approving transaction and in the consume condition | none |
| **Stale investigation** | Current prompt, current severity, open incident, checked under the incident's row lock | A decision made just before an escalation stands (it was right when made) |
| **Tampered investigation** | The runtime role cannot update or delete investigations; the target and fit are re-derived from live data; the approver must send the hash they reviewed | **A forged `INSERT` by a compromised API role** naming a valid action with a fitting target looks like a real row. 6c evaluated a separate investigator role and kept it open: it closes nothing while the same role can insert approvals and executions (`docs/DECISIONS.md`, Stage 6c). Reconciliation in `audit-verify` finds an approval or execution inserted without its record |
| **Target changes before execution** | The snapshot is exact; 6b re-derives it and consume requires an exact `snapshot_sha256` match; a mismatch refuses without burning, and a re-approval is needed | 6b must actually re-derive (6a gives the function and a test) |
| **Concurrent double approval** | The incident row lock, plus a partial unique index on live approvals | none |
| **Approval racing an escalation or close** | Approve, deny, the incident engine (every join `UPDATE`s the row) and `transition` all conflict on the **same row lock** (`SELECT ... FOR UPDATE` needs only the existing `UPDATE` grant). Tested both ways | none |
| **Injection through report or reason** | The report never feeds the action or target (code-derived); the approver picks from code-built candidates; the reason is one plain line, ≤500 characters, no control or invisible characters, stored as data, never logged, JSON-escaped by the CLI and labelled untrusted by the API | An approver who obeys a persuasive model. A notice is shown; it cannot stop a person |
| **Approver approves their own operator-created incident** | Not applicable today: incidents are created only by correlation rules and have no human creator. No self-approval rule is added because there is nothing to compare | Revisit when the console (7) lets operators create incidents |
| **An admin mints an approver for themself** | Nothing prevents it: the admin CLI is trusted and its `--actor` is self-declared | Open (7). The admin CLI actor is still self-declared; `docs/AUDIT.md` |
| **Lockout by the failed-login limit** | Limit is per direct peer address; `X-Forwarded-For` is not trusted | **All operators behind one shared proxy share one address: one attacker can lock them out for a minute at a time** (trusted-proxy setting needed, 9/10) |
| **Replay of an execute** | `UNIQUE (org_id, approval_id)`; a replay returns the first result; consume is single use | none |
| **Double execute under concurrency** | Incident row lock, then approval row lock; 20 concurrent calls give one execution (tested) | none |
| **Crash between consume and the action** | One transaction: everything rolls back, the approval is unused (tested by a forced failure after consume) | A crash after commit and before verify leaves a verify to resume (below) |
| **Target changed after approval** | The snapshot is re-derived under the lock; a difference is refused **without burning**; an already-reached goal is a recorded no-op | none |
| **Stolen approval token executes** | Needs a live approver's operator token of the same organization, in the transaction | an attacker with **both** |
| **A viewer or another tenant executes** | Role from the live row; the organization comes from the token; refusals are uniform before the token hash matched | none |
| **Stale cache makes verify pass falsely** | Verify waits out the cache lifetime and probes through the real cached resolver; a stale cache can only fail it | A guard cache in **another process** is bounded by the same TTL assumption; the gateway's own `GUARD_SETTINGS_CACHE_SECONDS` must not exceed the verify wait |
| **Partial success** | A revoke that leaves a token active, a block that does not refuse, a guard not enforcing: each is `verify_failed` with a closed code and an alert | The action is not undone (no rollback, below) |
| **Alert leaks secrets** | IDs and closed codes only; a canary test searches the body; destinations stay encrypted | none |
| **Crash between the `verify_failed` commit and the alert** | The alert is at-least-once with the execution ID as delivery ID; **only `POST execute` (an approver) resumes** it. `GET` and `status` never verify or alert | Until an approver repeats the POST, **no alert is sent for that execution**; there is no sweeper |
| **Master-key rotation** | Keyed hashes stop matching: every operator and approval token fails closed | Operators must be issued new tokens after a rotation |

## What 6c relies on

- **6b** (done) re-derives the snapshot with `actions.snapshot_for`, consumes with `consume_in`
  and writes its records through `records.append`. It runs in the API process with the API's
  database role.
- **6c** (done) changed the body of `records.append`: the chain link under a per-organization
  advisory lock, in the same transaction (`docs/AUDIT.md`). It also records who revoked agent
  tokens, API keys and operator tokens. Verifying investigation rows is not built.

## Open

- The admin CLI (`operator-*`, `mcp-approve`, ...) is still self-declared; operator and token
  creation record `created_by` as a name.
- Revoking an operator token records `cli:<actor> (self-declared)` (6c); it is still not a
  verified identity.
- `approvals` are never pruned; expired `operator_tokens` are (`docs/RETENTION.md`). The API's database role can insert an
  approval row, so a compromised API role could mint one it knows the hash of; the chain (6c) and a
  separate executor role (6b) are the answer.
- The failed-login limit locks out operators behind one proxy (above).
- **Not built in 6b:** undo or rollback of an executed action (an approver must re-approve a
  reverse action by hand, e.g. `guard-settings-set`); a sweeper for executions whose verify or
  alert never ran; a separate executor database role; the two-person rule beyond
  `EXECUTOR_REQUIRE_DIFFERENT_OPERATOR`.
- `agent_tokens`, `api_keys` and `operator_tokens` record who revoked (6c): the verified operator
  for an execution, `cli:<actor> (self-declared)` for the admin CLI.
- The verify probe covers the cache of the **executor's own process**; other processes are
  bounded by the same lifetime and the same settings.
