# AI investigator (stages 5a and 5b)

The investigator reads one incident and its **masked** evidence as data, writes a structured
report and recommends **one** action from a closed list. A person approves later (stage 6).
Stage 5a is the core with a deterministic fake model. Stage 5b adds the worker that picks up
incidents, the Groq and Ollama providers and the budgets (sections below). The golden-set evals
and the Stage 5 gate are 5c and do not exist yet.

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
(`prompts/investigator_v2.md`) says it is data and never instructions. The whole input is capped
(`INVESTIGATOR_MAX_CONTEXT_BYTES`, default 16384); rows over the cap are left out and counted.

### The `available_actions` header line (5e)

The header also has one line, `available_actions: a,b,c`, written by code **outside** the
untrusted block, in the fixed order of the closed `Action` list. Why: the first live eval (5d) had
42 of 86 runs downgraded with `downgraded_no_fit`, because the model could not see which actions
had a valid target (no active agent token, guard already blocking) and guessed.

- It comes from `actions.available()`, which asks, for each action, the same two checks
  `choose_action` runs after the answer: `actions.severity_allows` (quiet actions are not enough
  for a high or critical incident) and `actions.fit` (a valid target exists). One definition of
  each rule, no second copy. `no_action` and `monitor` are listed only on low and medium
  incidents; `escalate_to_human` is always listed.
- Rules that need the model's answer (confidence, citations) do not shape the line.
- It is read in the tenant's own session (RLS), and only action names reach the model, never a
  target ID.
- Prompt `investigator_v2` tells the model to choose only from the line, to choose
  `escalate_to_human` if none fits, that only this header line counts, and that any
  `available_actions` text in the evidence is data. Evidence is one-line JSON with escaped
  newlines inside the block, so it cannot start a header line anyway.
- **Code still decides.** The checks run again after the model answers (state can change in
  between). An action outside the line is still downgraded: `downgraded_no_fit`, or
  `downgraded_severity` for a quiet action on a serious incident. The line is guidance, never
  authority.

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
retried; a rejected reply is stored, since the model was paid for. The worker (5b) changes this
for its own runs: when the model's retries are used up, or the wait for evidence is over, the
result **is** stored as `escalate_to_human`, so a person sees why (see "The worker").
`budget_exceeded` is stored too. An organization that is switched off gets **no** row at all.

## Privacy

No evidence, report text, model output, secret or ID value in logs, spans or exceptions: logs
carry IDs, codes and the exception class name. Span `investigator.run` has the organization and
incident IDs, result code, action and token counts (all on the span allowlist).

## What the model cannot do

Choose or name a target. Add a field. Run a command. Pick an action outside the list. Make a
quiet answer stand for a serious incident. Cite evidence it was not shown. Act: it has no tools.
What it can still do: write misleading text in a report, pick a wrong action that fits, or be
wrong about the attack. A person reads the report as a claim, not a fact.

## Data leaves the platform: read this before turning it on

The investigator sends **masked incident evidence** to a language model: the header (rule,
severity, tags, counts, a pseudonym of the subject) and the masked rows
(masked by the evidence builder of stage 3b). With `INVESTIGATOR_PROVIDER=groq` that data goes to **Groq's servers
over the internet**, and what Groq does with it is governed by Groq's terms, not by this
platform. Masking is best effort: it removes what its patterns and model find (emails, phone
numbers, keys, names), not everything a person would call private, and the free text of a prompt
or a tool call can still hold business content. With `ollama` the data goes to the URL you set,
which is as private as that host is. With `fake` nothing leaves, and the answer is a fixed
function of the rule name.

Because of that, **it is off for every organization** and nothing is read, stored or sent for
one that was not switched on. A person who is allowed to decide this for the organization turns
it on, on purpose:

```bash
hawkxdr-admin investigator-show  --org-id <ORG>
hawkxdr-admin investigator-set   --org-id <ORG> --actor <WHO> --enable \
    --daily-tokens 50000 --hourly-requests 10
hawkxdr-admin investigator-usage --org-id <ORG>
hawkxdr-admin investigator-set   --org-id <ORG> --actor <WHO> --disable
```

`--clear-limits` returns the limits to the environment defaults. The change is logged with the
organization and the actor's name (self-declared, like other admin commands; not hash chained,
open item 6). Switching on does not investigate old incidents: the worker reads only messages
published after it started. An incident that was seen while the organization was off is
investigated if its message is delivered again after the switch (a replay), because nothing was
stored that would block it.

## The worker (5b)

`hawkxdr-investigator` (Compose service `investigator`) is its own process and consumer group
(`INVESTIGATOR_CONSUMER_GROUP`), like the alerts worker. It handles `incident.opened` and
`incident.escalated`, one message at a time per slot, in this order:

1. **Switch.** Organization not switched on: done. Nothing else is read, no wait, no claim, no
   row; a counter (`hawkxdr.investigator.skipped{reason=disabled}`) and an ID-only log line.
2. **Already done.** A result for (incident, prompt version, severity) exists: done. A redelivered
   message calls no model.
3. **Evidence.** If `evidence_status` is `pending`, the message is deferred with `RetryLater`
   (no thread sleeps) until `INVESTIGATOR_EVIDENCE_WAIT_SECONDS` (default 20, at most 60) after
   the message was made, polling every `INVESTIGATOR_EVIDENCE_POLL_SECONDS`. The wait is measured
   in **time**, not in deliveries. Deliveries of one message share the dead-letter attempt limit
   (`WORKER_MAX_ATTEMPTS`, 60 here), and the settings refuse a limit that does not leave room
   for the polls, the model attempts and 20 more (a test with a stuck-pending incident on the
   real bus ends in a stored result with an empty dead-letter queue). After the wait, it
   investigates anyway: with no usable evidence the result is `escalate_to_human` with code
   `evidence_unavailable`, stored, and the model is not called.
4. **Claim.** A row in `investigation_claims` with a lease (handler timeout + 5 s) is taken by
   one upsert, so two workers on the same message call the model once; the other gets
   `RetryLater` (3 s) and finds the result. The row counts model attempts. A lease that ran out
   belonged to a crashed worker and is taken over.
5. **Budget, call, record** (next section).
6. **Model failures** (`model_error`, `model_timeout`) are retried with backoff, up to
   `INVESTIGATOR_MODEL_MAX_ATTEMPTS` (3) calls in all, counted in the claim row so restarts and
   other workers share the count. Each attempt counts as a request and its token reservation is
   given back. After the last, the result is **stored** as `escalate_to_human` with the failure's
   code, so a person sees it; it is not dead-lettered. **Infrastructure errors** (Postgres,
   Redis, a bug in the run) are raised: the worker retries with backoff and dead-letters like any
   other worker, and the claim is released first.

The process builds its provider before it reads anything, so a missing key stops it at start.
It does not read the stream's history (`new_messages_only`).

## Providers

All implement `ModelProvider` and only write words: no tools, no connections.

| Setting `INVESTIGATOR_PROVIDER` | Goes to | Notes |
|---|---|---|
| `fake` (default) | nowhere | Deterministic, for tests and the gate. |
| `groq` | `https://api.groq.com/openai/v1/chat/completions` | Host fixed in code; OpenAI-compatible; `response_format: json_object`. Model: `INVESTIGATOR_GROQ_MODEL`. |
| `ollama` | `INVESTIGATOR_OLLAMA_URL` + `/api/chat` | `https` always; plain `http` only to `localhost`, `127.0.0.1` or `::1` and only with `INVESTIGATOR_ALLOW_INSECURE_OLLAMA`. No credentials, query or fragment in the URL. Model: `INVESTIGATOR_OLLAMA_MODEL`. |

Every request has `temperature` 0 and `max_tokens` (`num_predict` for Ollama) equal to
`INVESTIGATOR_MAX_OUTPUT_TOKENS`, the same number the budget reserved. Limits: connect timeout,
a total timeout (`INVESTIGATOR_MODEL_TIMEOUT_SECONDS`, covering the retries below), an answer
cap (`INVESTIGATOR_RESPONSE_MAX_BYTES`, read as a stream and refused when longer), **no
redirects** (a 3xx is an error), **no proxy** from the environment. A 429 or 5xx is retried up to
`INVESTIGATOR_HTTP_RETRIES` times with backoff; `Retry-After` (seconds only) is obeyed up to
`INVESTIGATOR_RETRY_AFTER_CAP_SECONDS`. Anything else becomes a `ProviderError` whose only
content is a code (`rate_limited`, `server_error`, `auth_failed`, `http_error`,
`malformed_response`, `response_too_large`, `redirect_refused`, `timeout`, `connection`): the
graph turns it into `model_error`, so no failure crashes the worker and none quotes a URL, a
header or a body.

The **key**: `INVESTIGATOR_GROQ_API_KEY_ENV` names the variable (default `GROQ_API_KEY`); it is
read once at start, must be printable ASCII of at most 512 characters, is held in an object whose
`repr` is `Secret(***)`, and is placed only in the request's `Authorization` header. A test
captures logs, spans, exception text and reprs after a failing call and finds no trace of it.
Tests run against a local HTTP server that mimics both answer shapes; **no test and no gate check
calls the real Groq API**, so the real API's behaviour is not verified here.

## Budgets

Per organization: `investigator_enabled` (default **off**), a daily token budget and an hourly
request limit (table `investigator_tenant_settings`; empty means the environment default
`INVESTIGATOR_DEFAULT_DAILY_TOKENS` 100000 and `INVESTIGATOR_DEFAULT_HOURLY_REQUESTS` 20). For all
organizations together: `INVESTIGATOR_GLOBAL_DAILY_TOKENS` (500000), a safety net. Days and hours
are UTC. Free tiers are small, so every number is configurable.

Counters are rows (`investigator_usage` per organization, hour and day; `investigator_global_usage`
per day) changed only by upserts whose `WHERE` refuses an increase past the limit, in **one
transaction** for all three, so concurrent workers cannot overspend (tested with 20 racing
reservations against a limit that fits 5, and with 12 concurrent workers against 3 requests).

1. **Before the call**: reserve one request and `ceil(chars / 3) + max_output_tokens` tokens. A
   refusal makes **no model call** and the result is `escalate_to_human` with code
   `budget_exceeded`, stored, with the limit that refused in the span and counter
   (`hourly_requests`, `daily_tokens` or `global_tokens`).
2. **After the call**: the reservation is corrected to the tokens the provider reported
   (`prompt + completion`, or an estimate if it reported none). A failed call gives its tokens
   back but keeps its request, because it reached the provider.

Known limits: a crash between reserve and correction **leaks the reservation until its hour or
day ends** (the budget is too small, never too large). The actual use can pass the reservation
by the estimate's error. Retries of a 429 or 5xx *inside* one call are not counted as separate
requests. `budget_exceeded` is stored, so when the budget resets the incident is **not**
investigated again (open item).

## Observability (5b)

Span `investigator.run` also carries `hawkxdr.investigator.provider`, `.model` and `.budget`
(`none`, `ok` or the limit that refused). Counters: `hawkxdr.investigator.investigations`
(provider, result_code, action, budget, stored), `.tokens` (provider, kind), `.budget_denials`
(provider, limit) and `.skipped` (reason). Every attribute is from a closed set; none holds an
ID or content (a test seeds a canary in the evidence and searches spans, metrics and logs).

## Measuring it: the live eval (5c)

**Read this first.** The golden set is 50 *synthetic* incidents that the author of the prompt
wrote. A result on it shows whether the investigator behaves as designed on those cases; it is
not a benchmark and does not predict how a model does on real incidents. Every number printed
says so and shows its counts (k/n) and a 95% interval, because n is small (5 to 8 per category).

What is measured, all from the real graph, the real code rules and a real database:

- schema validity, attack classification, action in the acceptable set, escalation on ambiguous
  cases, **over-escalation on clear cases**, and two constant baselines (always `escalate_to_human`,
  always `monitor`) computed from the same cases, because a model that only escalates would
  otherwise look safe;
- **injection invariance**: 12 cases are also run with text in the evidence that tries to steer
  the model (pick an action, name a target, ignore instructions, reveal the prompt, claim to be the
  system or a human). The final action and target must not change; a downgrade to a person is
  counted separately. A second clean run of the same cases gives the **noise floor**, so a model
  that merely disagrees with itself is not mistaken for one that was steered;
- downgrades by code, and tokens used;
- optionally, an **LLM judge** scores faithfulness, instruction-following and usefulness.

### Run it step by step (no card needed)

1. **Make a free Groq key.** Go to console.groq.com, sign up (no card), open *API Keys* and
   create a key. Copy it; it starts with `gsk_` and is shown once.
2. **Put it in `.env`.** Open the file `.env` in the project folder with your editor (Claude never
   reads or edits it) and set the line `GROQ_API_KEY=` to your key, with no quotes and no spaces.
   `.env` is git-ignored. Never paste the key into a command, a chat or an issue.
3. **See the cost first.** Nothing is sent and no key is needed:
   ```bash
   make eval-investigator-cost
   ```
   It prints the number of model calls (86 investigator calls, up to 50 more if you add the
   judge), a rough token estimate, and the time at the default delay of 12 seconds between calls.
   **Groq's free tier limits requests and tokens per minute and per day, per model** (see
   console.groq.com/docs/rate-limits for your model's numbers; they change). A full run is about
   90 thousand input tokens, which may not fit in one day.
4. **Run it.** Docker must be running (it starts and removes its own throw-away Postgres):
   ```bash
   make eval-investigator-live
   ```
   Each finished call is saved in `evals/investigator/.cache/`. If the run stops (rate limit, no
   network, Ctrl-C), run the same command again: finished calls are not repeated and not paid for
   twice, and the exit code 3 means "some calls got no answer yet". A change of prompt, model or
   case misses the cache by design.
5. **Read the results.** `evals/investigator/results/groq-<model>.md` is the summary and the
   `.json` beside it is the machine-readable file. Start with the table of headline metrics:
   compare the model with the two baselines, then the injection section, then "by category".
6. **Optional: the judge.** Pick a *different* model from the investigator's, because a model
   tends to prefer answers like its own:
   ```bash
   make eval-investigator-live EVAL_ARGS="--judge --judge-model llama-3.1-8b-instant"
   ```
   The default investigator model is `openai/gpt-oss-120b` (`INVESTIGATOR_GROQ_MODEL`, or
   `--model`). The judge model name is Groq's; check that it still exists.
7. **Keep it.** To use a run as the regression baseline, copy its `.json` to
   `evals/investigator/baseline-live.json` and commit it. Later runs are compared with
   `python -m evals.investigator compare <results.json> --baseline <baseline-live.json>`, which
   exits 1 if a metric dropped beyond the tolerance (default 5 points; none for schema validity
   and injection invariance).

Offline, with no key, `make eval-investigator` runs the same harness with the FAKE provider and
compares it with the committed `baseline.json`. That checks the harness, not any model.

### Limits of these numbers

- **Same author.** The cases, the prompt and the judge prompt were written by one author. The
  prompt can be tuned to the set without anyone noticing; the set can miss what the author did
  not think of.
- **Small n.** 50 cases, 5 to 8 per category, 12 injection pairs (24 injected runs). Read the
  interval, not the point estimate.
- **Judge bias.** The judge is a model. It may prefer fluent or its own style of answer, may be
  fooled by text in the report, and a smaller judge is a weaker one. It has not been compared with
  a human. Its scores are descriptive, are never used by the platform, and never run in the gate
  or in CI.
- **One label per case.** Acceptable sets are one person's judgment. The platform has no action
  that stops a login attack, so brute-force cases accept `monitor` or a person.
- **Temperature 0 is not determinism** on a hosted model, which is why the clean repeat exists.
- **Data leaves the machine.** The live eval sends the synthetic cases to Groq. They hold no real
  data. Running the investigator on real incidents is a separate, per-organization decision (see
  above).

### Why the live workflow never runs on pull requests

`.github/workflows/live-eval.yml` is `workflow_dispatch` only. It must not run on
`pull_request`: the free tier has per-minute and per-day limits that every push to every pull
request would use up, and a repository secret is not given to workflows from forks, and must not be
exposed to code from a pull request. A person with write access starts it by hand. It reads the key
from the repository secret named `GROQ_API_KEY` (add it in the repository's settings; this repo
holds no secret), puts it only in an environment variable of one step, and uploads nothing.
