# AI investigator (stage 5a)

The investigator reads one incident and its **masked** evidence as data, writes a structured
report and recommends **one** action from a closed list. A person approves later (stage 6).
Stage 5a is the core with a deterministic fake model. The worker that picks up incidents, real
model providers, budgets and the golden-set evals are 5b and 5c and do not exist yet.

Core rule: **the model writes words and picks one value from a list. Code decides everything
else.**

## Flow

LangGraph graph, `hawkxdr/investigator/graph.py`:

```
load_context -> analyze (model) -> validate -> choose_action -> result
```

Only `analyze` calls the model. A failure in any node goes straight to `result` as
`escalate_to_human` with a short code. Limits are fixed: **no automatic retries** (no node has a
retry policy, and a test shows a failing model is called once), **at most 10 steps**
(`RECURSION_LIMIT`; a run takes 5), and a **model timeout** (`INVESTIGATOR_MODEL_TIMEOUT_SECONDS`,
default 30) that fails closed. `langgraph` is pinned to an exact version in `pyproject.toml`.

Run it with `hawkxdr-admin investigate --org-id ... --incident-id ...` (fake provider only) and
read stored results with `hawkxdr-admin investigation-show`. Neither takes a secret.

## What the model sees

Incident ID, rule, severity, status, tags, item count, first and last seen, the **pseudonym** of
the subject (the 3c keyed HMAC, never the identifier) and the masked evidence rows (3b).
Evidence is chosen by an allowlist of fields. Actor, session, source, token, username and email
are dropped even though masked. The correlation key, application ID and token ID never enter the
context. Evidence is placed between `<untrusted_evidence>` markers after a fixed notice, as
ASCII JSON with `<` and `>` escaped, so it cannot close the block. The system prompt
(`prompts/investigator_v1.md`) says it is data and never instructions. The whole input is capped
(`INVESTIGATOR_MAX_CONTEXT_BYTES`, default 16384); rows over the cap are left out and counted.

## The report

Pydantic, strict, extra fields forbidden: `summary` (600 characters), `likely_attack`
(`prompt_injection`, `tool_misuse`, `access_control`, `leaked_secrets`, `pii_leak`, `unknown`),
`confidence` (`low`, `medium`, `high`), `reasoning` (5 lines of 200), `recommended_action` and
`evidence_item_ids` (20, and only items the model was shown). Control and invisible characters
are refused. A reply that does not validate is **rejected**: nothing is repaired or guessed.

## Actions and targets

The model names an action. Code derives the target, or leaves it empty. A target is **one
thing**: one ID of one kind.

| Action | Target | Fits only if |
|---|---|---|
| `no_action`, `monitor` | none | always (but see severity rule) |
| `escalate_to_human` | none | always |
| `revoke_agent_tokens` | `agent_token`: the ID in the incident's `token:` key. Else `app_tokens`: the application ID, meaning **all active tokens of that application at the time a person approves** (so stage 6 can bind one approval to it) | the key's token is active, or the application has an active token |
| `block_mcp_tool` | `mcp_tool`: the one registered, not yet blocked tool that the incident's denials name | exactly one such tool |
| `disable_api_key` | none, `needs_human_target` is set (incidents carry no key ID) | the incident has an application |
| `enable_guard_block_mode` | `org`: the organization ID (guard settings are per organization) | enforcement is `alert_only` **or** dry run is on |

## Rules in code (not in the prompt)

First that applies decides, and each ends in `escalate_to_human` (the model's choice stays in
`model_action`):

1. Reply fails validation, model error, timeout, graph limit: escalate (`rejected_invalid`,
   `model_error`, `model_timeout`, `graph_limit`, `internal_error`).
2. Evidence not ready: escalate with no model call (`evidence_unavailable`).
3. `confidence` is `low` (`downgraded_low_confidence`).
4. Cited item the model was not shown (`downgraded_bad_citation`).
5. `monitor` or `no_action` for a `high` or `critical` incident (`downgraded_severity`).
6. The action does not fit the incident (`downgraded_no_fit`).

Output has no free-text command field. There is nowhere for a command or a target to go.

## Report text is untrusted

`summary` and `reasoning` are **untrusted, AI-generated text**. Any later consumer (alerts, the
console, a ticket) must escape it, label it as AI-generated, and must **never** use it as a
command or a target. A target comes only from `investigations.target`, which code wrote from the
incident. A test puts real token and application IDs in the summary and shows the stored target
ignores them. The CLI prints `report_notice` beside the report.

## Storage

Table `investigations` (migration `0013`): forced RLS, runtime role has **SELECT and INSERT
only**. Columns: incident, prompt version and SHA-256, model name and version, the severity and
item count seen, the report, `model_action`, `recommended_action`, `target`, `needs_human_target`,
`status` (`completed` or `rejected`), `result_code`, token counts. No evidence is copied.

One result per **(organization, incident, prompt version, incident severity at the time)**. A
repeat run calls no model and returns the stored result; concurrent runs leave one. An incident
that escalates gets a new result and the old one stays. A failure a later run may fix (model
error, timeout, evidence not ready, graph limit) is returned but **not stored**, so it can be
retried; a rejected reply is stored, since the model was paid for.

## Privacy

No evidence, report text, model output, secret or ID value in logs, spans or exceptions: logs
carry IDs, codes and the exception class name. Span `investigator.run` has the organization and
incident IDs, result code, action and token counts (all on the span allowlist).

## What the model cannot do

Choose or name a target. Add a field. Run a command. Pick an action outside the list. Make a
quiet answer stand for a serious incident. Cite evidence it was not shown. Act: it has no tools.
What it can still do: write misleading text in a report, pick a wrong action that fits, or be
wrong about the attack. A person reads the report as a claim, not a fact.
