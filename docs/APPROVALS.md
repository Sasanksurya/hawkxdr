# Operators and approvals (Stage 6a)

AI investigates, policy blocks, **a human approves**, the system acts and proves it worked. This
stage builds the human step: verified operators, and an approval that issues a single-use token
bound to one investigation, one action and one target. **Nothing here executes anything.** The
executor and the verify step are 6b; the hash-chained audit log is 6c. 6a is built so they plug
in without changing it (see "What 6b and 6c rely on").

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

Responses are `Cache-Control: no-store`. Refusals carry a closed reason code: 403 `forbidden`,
404 `not_found`, 422 for wrong input (`ttl_out_of_range`, `reason_invalid`, `target_required`,
`target_not_a_candidate`, `target_not_allowed`), 409 for the state of the investigation (below).

### Rate limits

Redis fixed windows (the first rate limiter in the API; intake still has none). Per operator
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

## Consuming (called by 6b; built and tested here)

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

The executor (6b) **re-derives the snapshot** with `service.current_snapshot` (the same code
approval used) and passes its hash. Any difference from the approved one refuses **without burning
the approval**. For `app_tokens`: a token added, revoked or expired since approval changes the
set, so the executor cannot proceed and **a new approval is needed**. The approved set is exact;
tokens issued after approval are not part of it and are not covered.

`consume` does not re-check staleness: it proves "this human approved exactly this, and it is
unchanged". Whether to still act after a severity rise is 6b's policy.

## Records

`approval_records` is append-only (no `UPDATE`, no `DELETE`), written only through
`records.append`, in the transaction of what it records: `approved`, `denied`, `consumed`. Each has
the verified operator's ID, name and role **at that time**, the investigation, action, target,
snapshot hash, the investigation hash, an optional `reason`, `schema_version`, a `content_hash`
(SHA-256 of canonical JSON, reproducible from the row) and a per-table `seq`. **No model text is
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
| **Tampered investigation** | The runtime role cannot update or delete investigations; the target and fit are re-derived from live data; the approver must send the hash they reviewed | **A forged `INSERT` by a compromised API role** naming a valid action with a fitting target looks like a real row. Closing it needs signing or chaining investigation rows (6c) |
| **Target changes before execution** | The snapshot is exact; 6b re-derives it and consume requires an exact `snapshot_sha256` match; a mismatch refuses without burning, and a re-approval is needed | 6b must actually re-derive (6a gives the function and a test) |
| **Concurrent double approval** | The incident row lock, plus a partial unique index on live approvals | none |
| **Approval racing an escalation or close** | Approve, deny, the incident engine (every join `UPDATE`s the row) and `transition` all conflict on the **same row lock** (`SELECT ... FOR UPDATE` needs only the existing `UPDATE` grant). Tested both ways | none |
| **Injection through report or reason** | The report never feeds the action or target (code-derived); the approver picks from code-built candidates; the reason is one plain line, ≤500 characters, no control or invisible characters, stored as data, never logged, JSON-escaped by the CLI and labelled untrusted by the API | An approver who obeys a persuasive model. A notice is shown; it cannot stop a person |
| **Approver approves their own operator-created incident** | Not applicable today: incidents are created only by correlation rules and have no human creator. No self-approval rule is added because there is nothing to compare | Revisit when the console (7) lets operators create incidents |
| **An admin mints an approver for themself** | Nothing prevents it: the admin CLI is trusted and its `--actor` is self-declared | Open (6c, 7) |
| **Lockout by the failed-login limit** | Limit is per direct peer address; `X-Forwarded-For` is not trusted | **All operators behind one shared proxy share one address: one attacker can lock them out for a minute at a time** (trusted-proxy setting needed, 9/10) |
| **Master-key rotation** | Keyed hashes stop matching: every operator and approval token fails closed | Operators must be issued new tokens after a rotation |

## What 6b and 6c rely on

- **6b** calls `service.current_snapshot` and `service.consume`, and writes its own records through
  `records.append`. The executor needs an authenticated approver (the person who runs it), so its
  own DB role can later be separated from the API's.
- **6c** changes only the body of `records.append` (chain link under a per-organization advisory
  lock, same transaction). Records already carry `schema_version`, `content_hash` and `seq`.
  Actor-on-revocation and verifying investigation rows are 6c.

## Open

- The admin CLI (`operator-*`, `mcp-approve`, ...) is still self-declared; operator and token
  creation record `created_by` as a name.
- Revoking an operator token does not record who (log line only).
- `approvals` and `operator_tokens` are never pruned (9). The API's database role can insert an
  approval row, so a compromised API role could mint one it knows the hash of; the chain (6c) and a
  separate executor role (6b) are the answer.
- The failed-login limit locks out operators behind one proxy (above).
