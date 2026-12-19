# Pruning and retention (Stage 6d)

`hawkxdr-admin retention-run` deletes old data. It is a **dry run unless `--apply`**, it runs as
its own database role (`hawkxdr_retention`), and **nothing is deleted until you set a period**.

## Running it

In Compose the command is the one-shot `retention` service. It is not started by `make up`.

```bash
# 1. See what would go, and what is held and why. Changes nothing.
docker compose -f deploy/docker-compose.yml run --rm retention --org-id ORG_ID

# 2. Delete. --as-of is the value the dry run printed, so nothing newer than what you saw goes.
docker compose -f deploy/docker-compose.yml run --rm retention --org-id ORG_ID \
  --apply --as-of 2027-01-31T10:00:00+00:00 --actor sam

# Every organization: --all, and for --apply also --yes-all.
docker compose -f deploy/docker-compose.yml run --rm retention --all
docker compose -f deploy/docker-compose.yml run --rm retention --all \
  --apply --as-of 2027-01-31T10:00:00+00:00 --actor sam --yes-all
```

The periods come from the environment (`deploy/.env`), or for one run from `-e`:

```bash
docker compose -f deploy/docker-compose.yml run --rm -e RETENTION_EVENT_DAYS=90 retention --all
```

Output is JSON per organization: `eligible` and `held` for a dry run, `deleted`, `interrupted`
and `skipped_incidents` for an apply. Exit code **0** done, **1** some batches were given up on a
lock or a timeout (run it again), **2** a usage or configuration error. `--as-of` must carry its
UTC offset and may not be in the future.

There is no scheduler. Call it from your own cron: dry run, read `as_of`, apply.

## What goes, and when

| Setting | Tables | Minimum | Age counted from |
|---|---|---|---|
| `RETENTION_EVENT_DAYS` | `events`, `guard_decisions`, `mcp_gateway_events`, `correlation_signals`, `event_processing` | 7 | receipt |
| `RETENTION_EVENT_KEY_DAYS` | `event_keys` (empty: as long as events; never shorter) | 7 | receipt |
| `RETENTION_INCIDENT_DAYS` | resolved `incidents`, with `incident_items`, `incident_evidence`, `investigations`, `investigation_claims`, `alert_deliveries` | 30 | resolution |
| `RETENTION_TOKEN_DAYS` | `agent_tokens`, `operator_tokens` | 7 | expiry |
| `RETENTION_TOOL_CHANGE_DAYS` | `mcp_tool_changes` | 90 | creation |

An unset period keeps that category for ever. A period below its minimum is refused at start.

**Never pruned:** `approval_records`, `audit_chain`, `approvals`, `executions`, `operators`,
organizations, applications, API keys, signing secrets, settings and their history. The outbox
keeps its own cleanup in the relay. Usage counters and Redis dead letters are not covered.

## What is held, however old

| Row | Held while | Reported as |
|---|---|---|
| an incident, with everything of it | it is not resolved | `unresolved` |
| an incident, with everything of it | it has any approval, approval record or execution | `approval` |
| an event, guard decision or gateway denial | a kept incident refers to it | `incident` |
| an event, guard decision or gateway denial | no worker has processed it, so detection never saw it | `unprocessed` |
| a processing record | its event, decision or denial is kept | `row_kept` |
| an event key | its event is kept | `event_kept` |
| an agent token | an approval names it, as target or in its snapshot | `approval` |
| an agent token | a kept gateway denial or incident names it | `gateway_denial`, `incident` |
| a tool change | an approval targets the tool | `approval` |
| a tool change | a kept incident has a denial naming a tool of that name | `incident` |

So the raw event behind an incident lives as long as the incident: for an approved or denied one,
**for ever, unmasked**. Unresolved incidents and unprocessed rows pile up until someone resolves
the incident or replays the message; a dry run shows both.

**`correlation_signals`: no kept incident, approval or record refers to them.** A signal is an
item still *below* a threshold. Opening an incident deletes the signals it used; what the
incident keeps is `incident_items`. They matter for at most twice a rule's window (two days at
the longest), well under the 7-day minimum, so they need no hold.

**`mcp_gateway_events`: kept incidents do refer to them** (`incident_items` of type
`gateway_denial`), so they have the `incident` hold. Approvals and records do not refer to them
directly: a `block_mcp_tool` approval names the tool, through the incident's evidence.

## The role and what the database enforces

`hawkxdr_retention` can delete from the tables above and nowhere else. It reads only IDs, times
and reference columns, never an event payload, evidence text or a token hash. It works one
organization at a time under row-level security. It holds `UPDATE` on one column of each table
only so that it can lock rows, and a policy refuses every new version of a row.

The database also holds it, whatever the command asks (migration `0018`): it cannot delete a
row younger than the **minimum** ages, a row a hold covers, an unprocessed event, or a child of
an incident that may not go.

`hawkxdr_app` no longer has `DELETE` on `events`, `event_keys`, `event_processing` or
`guard_decisions`. `make gate` checks that only the `retention` service has
`RETENTION_DATABASE_URL`, and that it has neither the master key nor `DATABASE_URL`.

## Live traffic

A prune does not block intake, the guard or approvals:

- deletes run in batches of `RETENTION_BATCH_SIZE` (1000), each its own transaction;
- rows that live work holds locked are **skipped** (`SKIP LOCKED`), and an incident whose row or
  any child is locked is left whole for a later run;
- every retention transaction has a `lock_timeout` (`RETENTION_LOCK_TIMEOUT_MS`, 1000) and a
  `statement_timeout` (`RETENTION_STATEMENT_TIMEOUT_MS`, 30000). A batch that hits either is
  rolled back and reported as `interrupted`.

One narrow wait remains: a client that sends again an `event_id` older than the key period,
while the batch deleting that key is open, waits for the batch to commit.

After its key is pruned, an `event_id` sent again is **accepted as new**. A dead letter replayed
after its row was pruned goes back to the dead letters.

## The log

Every batch writes one `retention_log` row in its own transaction: `run_id`, `as_of`, the
settings used, the rows deleted per table, and the actor as `cli:<name> (self-declared)`. A run
that finds nothing writes one row with no counts. The retention role may only insert; the
runtime role has no access. Read it as a database administrator:

```bash
docker compose -f deploy/docker-compose.yml exec postgres \
  psql -U postgres -d hawkxdr -c "SELECT * FROM retention_log ORDER BY created_at DESC LIMIT 20"
```

**The log is not tamper-proof.** It is not hash-chained or anchored. Whoever can write the
database, or has the retention password, can change what it says: the first can rewrite it, the
second can add false rows. The actor is a name someone typed. Ship it elsewhere if you need
evidence of what was deleted.

## Upgrading, and the password

A volume created before 6d has no `hawkxdr_retention` role. Set `HAWKXDR_RETENTION_PASSWORD`
(for example `openssl rand -hex 32`) in `deploy/.env`, then:

```bash
make roles
make up
```

Compose will not start without the variable. `make roles` creates a missing role and **never
changes the password of an existing one**. To reset an existing role's password, run this and
type the new value twice (psql hashes it before sending, so it appears in no log or shell
history), then put the same value in `deploy/.env`:

```bash
docker compose -f deploy/docker-compose.yml exec postgres psql -U postgres -d hawkxdr -c '\password hawkxdr_retention'
```

## Threat model

| Threat | Defence | What remains |
|---|---|---|
| A typo or bad setting deletes too much | unset means nothing; minimum ages; dry run; `--as-of`; `--yes-all` | a valid but too-short period does delete |
| The retention password is stolen | database policies; no payload access | everything past the **minimum** ages can be deleted, even where you configured longer, and false log rows can be written |
| Evidence in use is removed | holds in the command and in database policies | a future table that refers to events needs its own hold |
| A decision races a prune | incident row lock, then the check again; foreign keys | none expected |
| Cross-tenant deletion | one organization per transaction under row-level security | the role can choose which organization |
| The audit trail is pruned | no delete grant; test and gate check | the database owner still can, and `audit-verify` shows it |
| Data believed gone | this page | backups, WAL, logs and traces still hold it |

Rows are deleted; monthly partitions are not dropped. Postgres reuses the space but does not
return it to the operating system.
