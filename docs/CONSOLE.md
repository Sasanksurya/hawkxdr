# Operator console (stages 7a and 7b)

A web page for operators to look at incidents, investigations, approvals, executions and the
audit chain. Since 7b an **approver can approve, deny and execute** from it. A viewer only reads.
It **cannot create operators or manage tokens** (the admin CLI does). The server decides what is
allowed: hiding a control from a viewer is presentation, and the API answers a viewer's decision
with `403` whatever sends it.

## Run it

```bash
make up
```

Open <http://127.0.0.1:8080>. Make an operator and a token with the admin CLI (see
`docs/APPROVALS.md`), and paste the `hxo_...` token into the sign-in field. A `viewer` token is
enough to read everything; deciding needs an `approver`.

It is published on `127.0.0.1` only and speaks plain HTTP. To use it from another machine, put it
behind something that terminates TLS and authenticates the network; add that host name to
`server_name` in `console/nginx.conf`.

| Variable | Default | Where |
|---|---|---|
| `CONSOLE_IDLE_TIMEOUT_MINUTES` | 15 (1 to 60) | built into the console image: `make up` rebuilds it |
| `OPERATOR_RATE_AUDIT_PER_MINUTE` | 6 | API, per organization |
| `AUDIT_STATUS_MAX_RECORDS` | 5000 | API |
| `EXECUTOR_REQUIRE_DIFFERENT_OPERATOR` | `false` | API; when `true` the console only denies |

## Signing in and out

The token is held in a private field of one object in the page. It is never written to local or
session storage, cookies, IndexedDB or the URL, and it is sent only in the `Authorization`
header, to this origin. The role comes from `GET /v1/operator/me`, never from the page.

The approval token (`hxp_...`) is kept the same way and is never put on screen, not even in
part.

The operator token is forgotten on **Sign out**, a reload, the idle timeout (also after the computer
slept), the token's own expiry, any `401`, and when the page is left (so the back button does not
return to a signed-in page).

The field is `type=password` with `autocomplete=off` and no `name`. A browser or password manager
may still ignore that and offer to save it: refuse.

## Views

| View | Reads |
|---|---|
| Incidents, filtered by severity and status | `GET /v1/operator/incidents` |
| Incident: masked evidence, investigations, actions that fit now | `GET .../incidents/{id}` |
| Investigation (the decide screen) | `GET .../investigations/{id}`, `GET .../incidents/{id}` |
| Approvals: waiting, and history | `GET .../approvals/pending`, `GET .../approvals` |
| Executions and their verify and alert state | `GET .../executions`, `GET .../approvals/{id}/execution` |
| Audit chain self-check | `GET .../audit/status` |

Reading again is by the **Refresh** button; nothing polls.

- **Actions that fit now** is computed when you look. It is not what the model was offered when it
  investigated: that is not stored.
## Deciding

The decide screen is in this order, and an approver should read it in this order:

1. **Evidence**: all of it that was built, in time order. It says for how many items evidence is
   shown (the platform builds at most 20 rows per incident). Items the model cited are not marked.
2. **Proposed action and exact target**: kind, name and ID.
3. **What would change**, with the number of things affected now.
4. **Whether it can be undone.**
5. **The decision** (approvers only).
6. **The model's report**, last and closed, labelled "model output, can be steered by text in the
   evidence".

### What an approver should check

- **Does the evidence itself show the attack?** Decide from it, not from the report. In the 5f
  evaluation, text in the evidence made a model choose `disable_api_key`, a fitting action that
  every code rule passed (`docs/EVALS.md`). Human approval is the only control left.
- **Is the evidence asking for something?** Evidence that names an action, a tool, a token or an
  urgency is a warning, not an instruction.
- **Is this the right target?** Read its name and ID. For an API key, find out what uses it first.
- **Is the action proportionate** to what happened, and is a quieter one listed as fitting?
- **Can you undo it?** If not, be sure.
- If unsure, do not approve. Deny is final for that investigation; doing nothing is not.

| Action | Undo | Confirmation at Execute |
|---|---|---|
| `disable_api_key` | none: issue and deploy a new key | type the last 8 characters of the target ID |
| `revoke_agent_tokens` | none: issue new tokens | the same |
| `block_mcp_tool` | `hawkxdr-admin mcp-approve`, unless flagged | a second button |
| `enable_guard_block_mode` | `hawkxdr-admin guard-settings-set` | a second button |

Any other action would need the typed confirmation.

### Approve, then execute

Two steps. Approving runs nothing; it issues the approval token, which the page keeps in memory
for the Execute step.

- The console asks for a **120 s** approval life and shows a countdown. If the server's maximum
  is lower it refuses that, and the console then asks once more without a life, taking the
  server's default. That second send is the only one the console makes on its own, and it
  follows a refusal that wrote nothing.
- When it expires, approve again or deny.
- **A live approval blocks a new one** until it expires. This happens after a reload or sign-out
  (the token is gone), and after an execute refused because something changed. Deny clears it,
  and is final.
- One request per investigation is in flight at a time. **No other `POST` is retried.** After an
  answer that does not say what happened (a lost connection, a `5xx`, a redirect), the screen
  says the result is unknown. For execute it offers **Check state**, and sending again is safe:
  the server runs an approval at most once.
- While verification or its alert is pending, the token is kept for **Finish verification**. If
  the page is closed then, **nobody can finish it**: the CLI needs the token too.
- There is no idempotency key in the API. The server's own rules (one live approval, one denial,
  one execution per approval) are what stop a repeat.

With `EXECUTOR_REQUIRE_DIFFERENT_OPERATOR=true`, an approval made here could never be executed
(the other operator would need a token the console does not show). The console then offers Deny
only, and gives the CLI commands for two operators. `GET /v1/operator/me` says which it is.

## The new read endpoints

All take the operator token, run in the caller's own tenant session (row-level security), answer
`Cache-Control: no-store` and count against `OPERATOR_RATE_READS_PER_MINUTE`.

Lists are newest first with the ID as tie-break, 50 rows by default, **100 at most** (more is
refused, not cut). `next_cursor` is passed back as `cursor`. Unknown or repeated query parameters
are refused. An incident shows at most its first 100 items and 100 investigations.

None returns an event payload, a token or its hash or prefix, a snapshot, an alert destination or
a model's input.

Stage 7b added two fields, and no endpoint: `me` says `execute_requires_different_operator`, and
an investigation has `target_detail`, the stored target's name and how many things acting on it
would change now. A target the organization cannot see has no name and a count of 0.

## Audit status is a self-check

The screen says **"self-check by the API, not an independent audit; no anchors checked"**.

The API walks your organization's chain as its ordinary runtime role, under row-level security.
It is not given `AUDIT_DATABASE_URL`, `AUDIT_ANCHOR_KEY` or the `hawkxdr_audit` role. So:

- it finds a changed, removed or reordered record, and an approval or execution with no record;
- it **does not** find a rewritten chain or a cut tail;
- a compromised API could answer anything.

For an audit, run `hawkxdr-admin audit-verify --anchors` (`docs/AUDIT.md`). A chain longer than
`AUDIT_STATUS_MAX_RECORDS` is not walked, and the answer says so rather than passing.

## Threat model

**Protected:** the operator and approval tokens, the decision to act (an executed action can cut
off a customer's application), tenant incident data, and the truth of what the operator sees.

**Attackers:** whoever controls event, agent or model text; another tenant; another web page in
the same browser; a compromised npm package.

**What 7b changed:** script running in this page could now approve and execute, not only read.
The page holds both credentials, so needing two of them adds nothing against a compromised page.

| Threat | Defence |
|---|---|
| Injected evidence or report steers the human | Evidence first, report last, closed and labelled; "the model chose this"; typed confirmation for what cannot be undone |
| Misclick or double click | Typed confirmation or a second button placed away from the first; one request at a time; single use on the server |
| A viewer bypasses the page | The API checks the role, in the handler and in the transaction: `403` |
| Script injection from untrusted text | Text rendering only (no HTML, no markdown, no links); lint rules ban HTML sinks; `default-src 'none'` CSP with `'self'` only; Trusted Types with no policy |
| Text that misleads the reader | Control, direction and invisible characters are written out as `⟨U+XXXX⟩`; values are direction-isolated; long text is cut at 4,000 characters and marked |
| Token theft from the browser | Memory only, forgotten as above, no third-party script or font; the approval token never reaches the page |
| Token in logs or errors | Header or request body only; the proxy logs no header, body or query string; browser error text is dropped |
| A redirect carrying a token away | `redirect: "manual"`; a redirect is an error |
| Server text used to mislead on failure | Fixed messages; a failure's code only picks one and is never shown |
| Cross-tenant read | Organization comes from the token only; row-level security; tests per endpoint, and for target names |
| Clickjacking, CSRF, DNS rebinding | `frame-ancestors 'none'`; a bearer header and no cookies; unknown `Host` gets `421` |
| Writing through the proxy | `POST` to exactly three paths with lowercase IDs, JSON only, 4 KB, the address rebuilt from the matched parts, never re-sent; every other write is refused |
| State changes between review and approve | The server re-derives the target under the incident's lock and refuses what is stale |
| Supply chain | Two runtime packages, a committed lockfile, `npm ci --ignore-scripts`, `npm audit` |

**What is left:**

- A persuaded operator. Nothing in the console can tell that evidence or a report was written to
  steer them.
- "All active tokens of an application" means all at the moment of approval, which can include
  one issued after the screen was read. The count shown is not part of what is approved.
- A stolen approver token can approve and execute in a browser, as it already could through the
  API. Only `EXECUTOR_REQUIRE_DIFFERENT_OPERATOR` asks for a second person.
- A malicious browser extension, developer tools on an unlocked machine, or a compromised build
  can read the tokens and act.
- CSP cannot stop injected script from navigating the page to another site with a token in the
  address. Not injecting is the real defence.
- Plain HTTP on the loopback address: other users of the same machine could listen on the
  interface if they have the rights to.
- The clipboard the token was copied to is outside the console's control.
- **All console users share one failed-login limit.** The API counts failed logins by direct peer
  address, which is the proxy's, so 20 bad tokens in a minute locks everyone out of the console
  for that minute. Accepted while it is loopback only.
- Execute answers after verifying. The proxy waits 120 s; raise it in `console/nginx.conf` if
  `EXECUTOR_VERIFY_MAX_WAIT_SECONDS` is set far above its default of 30.

## Working on it

Node 22. `make console-check` runs what CI runs: `npm ci --ignore-scripts`, typecheck, lint,
tests, build, and `npm audit`
(any advisory in what ships; high or critical in the tools).

For a development server with reload, with the API from `make up`:

```bash
cd console && npm ci --ignore-scripts && npm run dev
```

The development server has no Content-Security-Policy; check changes that could affect it in the
built image. Tests run in jsdom, which does not enforce CSP either; `make gate` checks the headers.
