# Operator console (stage 7a): read-only

A web page for operators to look at incidents, investigations, approvals, executions and the
audit chain. It **cannot approve, deny, execute or manage tokens** (stage 7b, or the CLI).

## Run it

```bash
make up
```

Open <http://127.0.0.1:8080>. Make an operator and a token with the admin CLI (see
`docs/APPROVALS.md`), and paste the `hxo_...` token into the sign-in field. A `viewer` token is
enough to read everything.

It is published on `127.0.0.1` only and speaks plain HTTP. To use it from another machine, put it
behind something that terminates TLS and authenticates the network; add that host name to
`server_name` in `console/nginx.conf`.

| Variable | Default | Where |
|---|---|---|
| `CONSOLE_IDLE_TIMEOUT_MINUTES` | 15 (1 to 60) | built into the console image: `make up` rebuilds it |
| `OPERATOR_RATE_AUDIT_PER_MINUTE` | 6 | API, per organization |
| `AUDIT_STATUS_MAX_RECORDS` | 5000 | API |

## Signing in and out

The token is held in a private field of one object in the page. It is never written to local or
session storage, cookies, IndexedDB or the URL, and it is sent only in the `Authorization`
header, to this origin. The role comes from `GET /v1/operator/me`, never from the page.

The token is forgotten on **Sign out**, a reload, the idle timeout (also after the computer
slept), the token's own expiry, any `401`, and when the page is left (so the back button does not
return to a signed-in page).

The field is `type=password` with `autocomplete=off` and no `name`. A browser or password manager
may still ignore that and offer to save it: refuse.

## Views

| View | Reads |
|---|---|
| Incidents, filtered by severity and status | `GET /v1/operator/incidents` |
| Incident: masked evidence, investigations, actions that fit now | `GET .../incidents/{id}` |
| Investigation: report, decisions, and for approvers the Decide panel | `GET .../investigations/{id}` |
| Approvals: waiting, and history | `GET .../approvals/pending`, `GET .../approvals` |
| Executions and their verify and alert state | `GET .../executions`, `GET .../approvals/{id}/execution` |
| Audit chain self-check | `GET .../audit/status` |

Reading again is by the **Refresh** button; nothing polls.

- **Actions that fit now** is computed when you look. It is not what the model was offered when it
  investigated: that is not stored.
- **The Decide panel** shows approvers what approving would change and the CLI commands
  (`hawkxdr-operator show|approve|deny`). It never shows a token. Hiding it from viewers is
  presentation: a viewer can read the same data from the API, and the API refuses their
  decisions.

## The new read endpoints

All take the operator token, run in the caller's own tenant session (row-level security), answer
`Cache-Control: no-store` and count against `OPERATOR_RATE_READS_PER_MINUTE`.

Lists are newest first with the ID as tie-break, 50 rows by default, **100 at most** (more is
refused, not cut). `next_cursor` is passed back as `cursor`. Unknown or repeated query parameters
are refused. An incident shows at most its first 100 items and 100 investigations.

None returns an event payload, a token or its hash or prefix, a snapshot, an alert destination or
a model's input.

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

**Protected:** the operator token (an approver's can approve and execute through the API), tenant
incident data, and the truth of what the operator sees.

**Attackers:** whoever controls event, agent or model text; another tenant; another web page in
the same browser; a compromised npm package.

| Threat | Defence |
|---|---|
| Script injection from untrusted text | Text rendering only (no HTML, no markdown, no links); lint rules ban HTML sinks; `default-src 'none'` CSP with `'self'` only; Trusted Types with no policy |
| Text that misleads the reader | Control, direction and invisible characters are written out as `⟨U+XXXX⟩`; values are direction-isolated; long text is cut at 4,000 characters and marked |
| Token theft from the browser | Memory only, forgotten as above, no third-party script or font |
| Token in logs or errors | Header only; the proxy logs no header or query string; browser error text is dropped |
| A redirect carrying the token away | `redirect: "manual"`; a redirect is an error |
| Server text used to mislead on failure | Fixed messages by status; response bodies of failures are not shown |
| Cross-tenant read | Organization comes from the token only; row-level security; tests per endpoint |
| Clickjacking, CSRF, DNS rebinding | `frame-ancestors 'none'`; a bearer header and no cookies; unknown `Host` gets `421` |
| The read-only console used to act | The proxy passes only `GET /v1/operator/*`; the rest of the API is not reachable through it |
| Supply chain | Two runtime packages, a committed lockfile, `npm ci --ignore-scripts`, `npm audit` |

**What is left:**

- A malicious browser extension, developer tools on an unlocked machine, or a compromised build
  can read the token.
- CSP cannot stop injected script from navigating the page to another site with the token in the
  address. Not injecting is the real defence.
- Plain HTTP on the loopback address: other users of the same machine could listen on the
  interface if they have the rights to.
- The clipboard the token was copied to is outside the console's control.
- **All console users share one failed-login limit.** The API counts failed logins by direct peer
  address, which is the proxy's, so 20 bad tokens in a minute locks everyone out of the console
  for that minute. Accepted while it is loopback only.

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
