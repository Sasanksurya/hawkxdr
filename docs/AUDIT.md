# The audit chain, anchors and who revoked (Stage 6c)

Every approval record (`approved`, `denied`, `consumed`, `executed`, `verify_passed`,
`verify_failed`, `alert_sent`, `alert_failed`) is linked into a **per-organization hash chain**,
in the same transaction that writes the record. `hawkxdr-admin audit-verify` walks the chain and
reports the first place it is broken. A periodic **anchor** writes the chain head outside the
database. This page says exactly what that proves and what it does not.

## What the chain proves, and what it does not

**It detects (inside the database, with no anchor):**

| Someone... | `audit-verify` reports |
|---|---|
| edits a record's columns | `changed_record` at its `seq` (the content hash no longer matches the row) |
| edits a record **and** its `content_hash` | `link_mismatch` (the link covers the stored hash) |
| deletes a record in the middle (and its link) | `gap` at the missing `seq` |
| deletes a record but leaves its link | `orphan_link` |
| moves links around | `reorder` (or `broken_link`) |
| inserts a record without a link | `unchained_record` (and the database refuses it at commit unless the trigger was switched off) |
| inserts an `approvals` or `executions` row, or marks an approval consumed, with no record | `approval_without_record`, `consumption_without_record`, `execution_without_record` |

**It detects only with an anchor kept outside the database:**

| Someone... | `audit-verify --anchors` reports |
|---|---|
| **rewrites the whole chain**: edits a record, recomputes its content hash and every later link | `anchor_mismatch` at the anchored `seq`. Without an anchor the rewritten chain **verifies**. |
| **cuts the end** of the chain (the last records and their links) | `anchor_ahead`. Without an anchor a shorter chain **verifies**. |

**It does NOT prove, and cannot:**

- **That a record is true.** It proves a record has not changed since it was written. A
  **compromised API role can still insert a fake record**: it can call the same code (or the same
  `INSERT`s) that appends a valid link. A fake record that follows the protocol, with a matching
  `approvals` row and `executions` row, is indistinguishable from a real one. Reconciliation
  (above) catches only state inserted *around* the record writer, not a forged pair.
- **That nobody can rewrite it.** The chain is a plain SHA-256 chain with no secret, so that
  anyone, including an outside auditor, can verify it. Whoever can write the whole database can
  recompute every hash. Only an anchor held where that writer cannot reach (below) shows it.
- **The tail.** A chain with its last N records removed is a valid, shorter chain.
- **Anything before the anchors began.** The first run of `audit-anchor` is the first thing the
  chain can be checked against; records from before it are checked only against each other.
- **Records that were never written.** A decision that was made without a record is not found
  (except for the approval and execution rows reconciliation looks at).
- **That the audit commands were not tampered with.** Run them from an image you trust.

## How it works

### The table

`audit_chain (org_id, seq, record_id, prev_hash, link_hash, created_at)`, primary key
`(org_id, seq)`, unique `(org_id, record_id)`, a composite foreign key to `approval_records`.
Row-level security as everywhere; the runtime role has `SELECT, INSERT` only. It is a separate
table, not columns on `approval_records`, because `approval_records` is append-only (no
`UPDATE`) and so could not be back-filled.

```
genesis   = SHA256( "hawkxdr.audit.genesis" , org_id )
link_hash = SHA256( "hawkxdr.audit.v1" , org_id , seq , prev_hash , record_id , content_hash )
```

Each field is length-prefixed, so no two different tuples hash to the same bytes. The genesis of
each organization is bound to it, so one organization's chain cannot be spliced into another's.
`content_hash` is the record's own hash (stage 6a: SHA-256 of its canonical JSON), so the chain
covers every column of the record through it. `audit/hashing.py` is the one definition; the
migration carries a copy to back-fill old rows, and a test pins the copy to it.

### Appending

`records.append` is the only writer. In the record's transaction it takes
`pg_advisory_xact_lock` on the organization, reads the last link, and inserts `seq + 1`. So:

- Concurrent appends are serialized: a gapless `seq` (tested with 50 at once, and with executes,
  approvals and denials mixed). `seq` comes from the table under the lock, not from an identity
  column, so a rollback leaves no hole.
- The lock lasts until the transaction ends. In the executor that is the length of one execute.
  **Executes and decisions of one organization are serialized at the record**; other
  organizations are not affected.
- **Lock order:** the incident row lock, then the approval row lock, then the chain lock, last.
  Nothing holds the chain lock while waiting for another lock, so it cannot be part of a
  deadlock. The test that runs executes, approvals and denials together checks it.
- A **deferred constraint trigger** refuses to commit an `approval_records` row that has no link.
  Code that forgets the chain (an old image during a rolling deploy) fails loudly instead of
  leaving a hole. The runtime role cannot disable it (it does not own the table).

### Existing rows

Migration `0017` chained the rows that existed, once, per organization, **in ascending order of
`approval_records.seq`** (the insertion order). It runs with the table locked and in one
transaction. A test rebuilds a chain from scratch (downgrade, then upgrade) and checks it is
byte-for-byte the same.

### What is chained, and what is not

Only `approval_records`: it is append-only and never pruned. `approvals` changes state, so it is
not chained, but its consumption is covered by the `consumed` record. `executions` and
`investigations` are append-only and are covered through the `executed` and `approved` records
(which hold the investigation hash). Tables that will be pruned (denial events, expired tokens,
...) are **not** chained, so pruning (6d) never has to touch the chain.

## Verifying

```bash
hawkxdr-admin audit-verify --org-id ORG_ID [--anchors FILE|-]
hawkxdr-admin audit-verify --all [--anchors FILE|-]
```

Exit code **0** intact, **1** something is broken, **2** a usage or configuration error. Output is
JSON per organization: `chain_length`, `head_seq`, `head_hash`, `first_break` (`kind`, `seq`,
`record_id`) and up to 25 `findings`. It holds IDs and a closed kind only: **never** a record's
text. It runs in one `REPEATABLE READ` read-only transaction, so a concurrent append is seen
whole or not at all.

The kinds: `gap`, `reorder`, `broken_link`, `link_mismatch`, `changed_record`, `orphan_link`,
`unchained_record`, `approval_without_record`, `consumption_without_record`,
`execution_without_record`, `anchor_ahead`, `anchor_mismatch`. `--all` covers every organization
that has any chain, record, approval, execution or anchor.

## Anchors

```bash
hawkxdr-admin audit-anchor [--interval-seconds N]
```

Once, or every N seconds (the `audit` service in Compose: `AUDIT_ANCHOR_INTERVAL_SECONDS`,
default 300), it writes **one structured log line per organization with a chain**:

```json
{"event": "audit_anchor", "org_id": "...", "seq": 41, "link_hash": "...",
 "anchored_at": "2026-12-19T10:00:00+00:00", "mac": "..."}
```

`mac` is an HMAC-SHA256 under **`AUDIT_ANCHOR_KEY`** over the four other fields. `audit-verify
--anchors FILE` (or `-` for standard input) reads such lines, in any log format with the JSON
object somewhere on the line (a Compose prefix is fine), and checks each against the chain. A line
that claims to be an anchor and has a wrong MAC counts as a failure, not as an ignored line.

**An anchor only helps if the log goes somewhere that whoever can write the database cannot
change** (a log service with write-once retention, another account). The code can write the line;
it cannot make the destination safe. `docker compose logs audit` is not that destination.

### Why the anchor key is not derived from the master key

`AUDIT_ANCHOR_KEY` is its own setting: 64 hex characters from `openssl rand -hex 32`, never the
master key.

- The master key decrypts signing secrets and keys every token hash. The audit commands should
  need no such power, so a leak of the audit service never exposes it. `audit-verify` and
  `audit-anchor` **never receive the master key** (Compose does not pass it to the `audit`
  service, `AuditSettings` has no field for it, and a test and a gate check read the environment).
- The services that **do** hold the master key (the API, the workers, the gateway) must not be able
  to forge an anchor. If the anchor key came from the master key, a compromised API could write
  anchors that match a rewritten chain. A gate check shows that no service other than `audit` has
  `AUDIT_DATABASE_URL` or `AUDIT_ANCHOR_KEY` in its environment.
- Rotating either key never touches the other. (Rotating the anchor key makes the older anchors
  fail their MAC, so keep the old key while old anchors are still wanted.)

## Who may do what

| Role | Audit tables |
|---|---|
| `hawkxdr_app` (API, workers, CLI) | its own organization's chain, `SELECT, INSERT` (row-level security); cannot update or delete; cannot switch off the commit-time trigger |
| `hawkxdr_audit` (new) | `SELECT` on `audit_chain`, `approval_records`, `approvals` and `executions`, **every organization** (a `SELECT`-only policy for this role), and nothing else: no write, no other table. It can list organizations, which the runtime role cannot. |
| `hawkxdr_owner` | migrations; subject to row-level security like the rest |

`AUDIT_DATABASE_URL` is the audit role's connection. It is given to the `audit` service in
Compose and to nothing else.

## Who revoked

`agent_tokens`, `api_keys` and `operator_tokens` have a `revoked_by` column, set in the same
`UPDATE` as `revoked_at`. A `CHECK` allows exactly these forms (and `revoked_at` and `revoked_by`
are set together or not at all):

| Form | Meaning | Written by |
|---|---|---|
| `operator:<name> (<operator uuid>)` | **verified**: built only from an authenticated operator | the executor |
| `cli:<actor> (self-declared)` | what someone typed with `--actor` on the admin CLI. **Never verified.** | `agent-token-revoke`, `revoke-api-key`, `operator-token-revoke` |
| `unknown (before stage 6c)` | revoked before the column existed | the migration |

There is **no `system:` form**, because **no code path revokes a token or key by itself**.
Every path that sets `revoked_at` was found (and a test fails if a new one appears without a
revoker):

| Path | Table | Actor |
|---|---|---|
| `mcp_gateway.tokens.revoke_in` (via `revoke`, the CLI `agent-token-revoke`) | `agent_tokens` | `cli:...` |
| `mcp_gateway.tokens.revoke_in` (via the executor's `revoke_agent_tokens`) | `agent_tokens` | `operator:...` |
| `tenants.service.revoke_api_key_in` (via `revoke_api_key`, the CLI `revoke-api-key`) | `api_keys` | `cli:...` |
| `tenants.service.revoke_api_key_in` (via the executor's `disable_api_key`) | `api_keys` | `operator:...` |
| `approvals.operators.revoke_token` (CLI `operator-token-revoke`) | `operator_tokens` | `cli:...` |

Expiry is not a revocation and sets nothing. Revoking again keeps the **first** revoker and time.
The CLI's `--actor` is still a name anyone can type: `revoke-api-key` now **requires** `--actor`.
Signing-secret revocation (`app_signing_secrets`) is **not** covered and stays open.

## Operating it

- **Upgrade:** set `HAWKXDR_AUDIT_PASSWORD` and `AUDIT_ANCHOR_KEY` in `deploy/.env`, run
  `make roles`, then `make up` (the `migrate` service chains old rows).
- **Check now:** `docker compose -f deploy/docker-compose.yml exec audit hawkxdr-admin audit-verify --all`.
- **Check against anchors:** ship the `audit` service's log to your store; later,
  `... exec -T audit hawkxdr-admin audit-verify --all --anchors - < anchors.log`.
- **A failed verify is an incident**, not a bug to clear: find the first `seq`, compare with a
  database backup and with the anchors.

## Threat model

| Threat | Defence | Residual |
|---|---|---|
| **An edited record** | content hash recomputed from the row; the link covers it | an editor who also rewrites the whole chain (below) |
| **A deleted record** | `gap` / `orphan_link`; the link chain breaks | the **tail** is a valid shorter chain; only an anchor shows it |
| **A reordered chain** | each link covers its `seq` and the link before | none |
| **A whole-chain rewrite** | anchors with a MAC, written outside the database | **Undetectable without an anchor.** With one, detected only for what the last anchor covers: **records newer than the newest anchor can be rewritten undetected**, and a later anchor then anchors the rewritten chain |
| **A fake record inserted by a compromised API role** | reconciliation finds state inserted around the writer; the commit-time trigger refuses an unlinked record | **Not stopped.** The role can append a valid link to a fake record, with a matching approval and execution. The chain proves no change, not truth |
| **Concurrent appends breaking `seq`** | per-organization advisory lock, `seq` from the table, primary key as backstop | the lock serializes one organization's decisions at the record |
| **Pruning removing evidence** | neither the runtime role nor the retention role (6d, `docs/RETENTION.md`) has `DELETE` on `approval_records` or `audit_chain`; a test and a gate check | the database owner still can, and `audit-verify` shows it |
| **Cross-tenant chain reads** | forced row-level security on `audit_chain` for the runtime role; the audit role is read-only | the audit role sees every organization by design; guard `AUDIT_DATABASE_URL` |
| **The anchor key leaking** | its own key, held only by the `audit` service | whoever has it can forge anchors that agree with a rewritten chain |
| **The audit service compromised** | read-only role, no master key | it can write false anchors (it holds the key) |
| **The log sink is writable by the attacker** | none in code | **the anchors then prove nothing**; choose a sink they cannot change |
| **A secret in a report** | reports hold IDs and closed kinds only (a test searches for a canary) | none |

## Not built

- Chaining `investigations`, `approvals` state changes, and the other admin actions (guard
  settings, alert destinations, operators): still self-declared and not audited by the chain.
- A separate investigator database role (see `docs/DECISIONS.md`, Stage 6c): kept open.
- Signing-secret revocation records no revoker.
- No periodic `audit-verify` run: only anchors are scheduled. Run `audit-verify` from a job
  of your own and alert on exit code 1.
- A key ring for the anchor key.
