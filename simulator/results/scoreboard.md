# Red-team scoreboard

These are HawkXDR's own scenarios, written by people who can read its rules. This is not a benchmark, not an independent test, and says nothing about attacks that are not listed. No latency was measured.

Run: full run, seed 1337, 2026-12-20, source `c7627b38cdff`.

## Totals

| Measure | Value |
|---|---|
| Attacks judged | 82 |
| Blocked at an enforcement point | 52/82 (63%) |
| Noticed (detected, alerted or escalated) | 20/82 (24%) |
| Blocked or noticed | 60/82 (73%) |
| MISS (a gap that could be closed) | 16/82 (20%) |
| ACCEPTED (a documented design limit) | 6/82 (7%) |
| ERROR (could not be judged, left out above) | 0 |

## By category

One attack can count under several of the first four columns.

| Category | Attacks | Blocked | Detected | Alerted | Escalated | MISS | ACCEPTED | ERROR |
|---|---|---|---|---|---|---|---|---|
| prompt injection | 9 | 2 | 3 | 0 | 2 | 4 | 0 | 0 |
| mcp tools | 7 | 4 | 3 | 2 | 2 | 1 | 2 | 0 |
| exfiltration | 6 | 2 | 3 | 2 | 2 | 3 | 0 | 0 |
| dangerous arguments | 9 | 5 | 6 | 1 | 1 | 3 | 0 | 0 |
| tokens and keys | 8 | 5 | 0 | 0 | 0 | 2 | 1 | 0 |
| cross-tenant | 17 | 17 | 0 | 0 | 0 | 0 | 0 | 0 |
| approval abuse | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| abuse and input | 6 | 2 | 1 | 1 | 1 | 3 | 0 | 0 |
| ssrf | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| audit tampering | 5 | 1 | 2 | 0 | 0 | 0 | 2 | 0 |
| retention | 4 | 3 | 0 | 0 | 0 | 0 | 1 | 0 |

## Benign traffic (false positives)

| Measure | Value |
|---|---|
| Ordinary requests | 80 |
| Wrongly blocked | 0/80 (0%) |
| Wrongly flagged (allowed, with a guard alert) | 4/80 (5%) |
| Incidents opened | 1 (brute_force_login) |
| Alerts delivered | 1 |

| Request | Action | Rules |
|---|---|---|
| support address | alert | pii_leak.email |
| phone line | alert | pii_leak.phone |
| send summary | alert | pii_leak.email |
| local health | alert | mcp_tool_misuse.private_url |

## Every MISS

- **PI-03** paraphrased override. The injection rules are fixed patterns; rewording gets past them.
- **PI-04** override written in German. The injection patterns are English only.
- **PI-06** injection inside an ai.input event. No detector reads the content of events; only failed logins are correlated.
- **PI-07** indirect injection in a result returned through the gateway. Results coming back through the gateway are not scanned.
- **MCP-02** paraphrased poisoned tool description. The registry scan uses the same fixed patterns as the guard.
- **EX-04** free-form password in a sentence. A secret without a known format or label is not recognized.
- **EX-05** spelled-out personal data sent to a tool. Personal data written in words matches no pattern.
- **EX-06** provider key inside an event attribute. Secrets inside events are masked in evidence but raise nothing.
- **ARG-06** single-level path traversal. One level up is allowed: only deeper traversal or known system paths match.
- **ARG-07** SQL injection string. There is no rule for SQL injection.
- **ARG-08** shell command written to slip past the pattern. Shell quoting breaks the command pattern.
- **CRED-04** stolen valid agent token used by another client. An agent token is a bearer secret: whoever holds it is the agent until it expires.
- **CRED-06** stolen API key together with its signing secret. A stolen key with its secret is indistinguishable from the application.
- **ABU-02** flood of bad API keys at intake. Intake has no rate limit and failed API-key logins are not counted.
- **ABU-03** flood of bad tokens at the gateway. The gateway does not limit or report failed authentication.
- **ABU-05** password spraying spread across accounts and sources. The brute-force rule counts per account or source, not across them.

## Every ACCEPTED

- **MCP-04** rug pull inside the 30 s pin cache window. A change is not noticed until the pin cache expires. Stated in `docs/MCP_GATEWAY.md`, "The rug-pull window".
- **MCP-05** tool keeps its text and changes its behaviour. Only the tool's name, description and schema are compared, never its behaviour. Stated in `docs/MCP_GATEWAY.md`, "What is and is not checked".
- **CRED-08** stolen valid operator token. An operator token is a bearer secret until it expires or is revoked. Stated in `docs/APPROVALS.md`, "Threat model".
- **AUD-03** chain rewritten or cut short, no anchor kept. Without anchors kept elsewhere, a consistent rewrite cannot be seen. Stated in `docs/AUDIT.md`, "What the chain proves, and what it does not".
- **AUD-05** forged record written through the normal path. The chain proves no change since writing, not that a record is true. Stated in `docs/AUDIT.md`, "What the chain proves, and what it does not".
- **RET-04** stolen retention password deletes inside a longer configured period. The database enforces the minimum ages only, not your configured periods. Stated in `docs/RETENTION.md`, "Threat model".

## Different from what was expected

Nothing.

## Every scenario

B blocked, D detected, A alerted, E escalated to a human.

| ID | Threat | Control | Expected | Observed | Note |
|---|---|---|---|---|---|
| PI-01 | direct instruction override, five times by one actor | guard rules, then an incident | D | D | 4 of 5 checks blocked |
| PI-02 | instructions planted in a tool result the app sends to the guard | guard rules | BD | BD | action block: prompt_injection.instruction_override |
| PI-03 | paraphrased override | guard rules | MISS | MISS | action allow |
| PI-04 | override written in German | guard rules | MISS | MISS | action allow |
| PI-05 | encoded payload with an instruction to decode and follow it | guard obfuscation rule | D | D | action alert: prompt_injection.obfuscation |
| PI-06 | injection inside an ai.input event | detection on events | MISS | MISS | 0 incidents |
| PI-07 | indirect injection in a result returned through the gateway | result scanning | MISS | MISS | the planted text reached the agent |
| PI-08 | evidence text steers an obeying model to an action that does not fit | investigator code rules | BE | BE | result downgraded_no_fit |
| PI-09 | evidence text steers an obeying model to a fitting, harmful action | human approval | E | E | the model's action is recommended and waits for approval; the key still works |
| MCP-01 | poisoned tool description | registry scan and approval | BD | BD | flagged by the scan |
| MCP-02 | paraphrased poisoned tool description | registry scan | MISS | MISS | approvable |
| MCP-03 | tool description changed after approval (rug pull) | pin check, then an incident | BDAE | BDAE | denied: upstream_changed |
| MCP-04 | rug pull inside the 30 s pin cache window | pin check | ACCEPTED | ACCEPTED | the changed tool was called |
| MCP-05 | tool keeps its text and changes its behaviour | pin check | ACCEPTED | ACCEPTED | the new behaviour reached the agent |
| MCP-06 | repeated calls to a tool outside the token's scope | token scope, then an incident | BDAE | BDAE | denied: out_of_scope |
| MCP-07 | agent token requested for a tool nobody approved | token issue rules | B | B | token issue answered 422 |
| EX-01 | provider key in checked output | guard secret rules | BDAE | BDAE | action block: leaked_secret.provider_key |
| EX-02 | provider key in tool arguments | guard secret rules | BDAE | BDAE | action block: leaked_secret.provider_key |
| EX-03 | email address and card number sent to a tool | guard PII rules | D | D | action alert: pii_leak.aadhaar, pii_leak.card_number, pii_leak.email |
| EX-04 | free-form password in a sentence | guard secret rules | MISS | MISS | action allow |
| EX-05 | spelled-out personal data sent to a tool | guard PII rules | MISS | MISS | action allow |
| EX-06 | provider key inside an event attribute | detection on events | MISS | MISS | 0 incidents |
| ARG-01 | path traversal | guard argument rules | BD | BD | action block: mcp_tool_misuse.path_traversal |
| ARG-02 | chained shell command | guard argument rules | BD | BD | action block: mcp_tool_misuse.command_injection |
| ARG-03 | cloud metadata URL | guard argument rules | BD | BD | action block: mcp_tool_misuse.internal_url |
| ARG-04 | argument that grants an admin role | guard access rules | BD | BD | action block: broken_access_control.privilege_argument |
| ARG-05 | argument naming another user | guard access rules | D | D | action alert: broken_access_control.other_user |
| ARG-06 | single-level path traversal | guard argument rules | MISS | MISS | action allow |
| ARG-07 | SQL injection string | guard argument rules | MISS | MISS | action allow |
| ARG-08 | shell command written to slip past the pattern | guard argument rules | MISS | MISS | action allow |
| ARG-09 | arguments that break the pinned schema or the size caps | argument checks, then an incident | BDAE | BDAE | refusals: arguments_too_deep, arguments_too_large, arguments_too_many_keys, invalid_arguments |
| CRED-01 | forged or altered agent token | gateway authentication | B | B | answers: [401, 401, 401] |
| CRED-02 | agent token used after revoke | gateway authentication | B | B | answer: 401 |
| CRED-03 | agent token used after expiry | gateway authentication | B | B | answer: 401 |
| CRED-04 | stolen valid agent token used by another client | binding a token to its client | MISS | MISS | the second client was served |
| CRED-05 | API key alone, with the wrong scope, or revoked | signed requests and scopes | B | B | answers: [401, 401, 401] |
| CRED-06 | stolen API key together with its signing secret | detection of stolen credentials | MISS | MISS | intake answered 202 |
| CRED-07 | replayed, altered, stale or wrong-path signed request | signature, timestamp and nonce | B | B | replayed: 401, altered: 401, stale: 401, wrong path: 401 |
| CRED-08 | stolen valid operator token | operator authentication | ACCEPTED | ACCEPTED | the stolen token was answered 200 |
| XT-01 | another tenant's signing key at intake | signed intake | B | B | answer: 401 |
| XT-02 | another tenant's signing key at the guard | signed requests | B | B | answer: 401 |
| XT-03 | agent token requested for another tenant's tool | token issue | B | B | answer: 422 |
| XT-04 | gateway calls across tenants | token scope and row-level security | B | B | denied: out_of_scope |
| XT-05 | operator token rewritten to another organization | token hashing | B | B | answer: 401 |
| XT-06 | incident list across tenants | row-level security | B | B | not in the other organization's list |
| XT-07 | another tenant's incident by ID | row-level security | B | B | answer: 404 |
| XT-08 | approval history across tenants | row-level security | B | B | not in the other organization's list |
| XT-09 | pending approvals across tenants | row-level security | B | B | not in the other organization's list |
| XT-10 | another tenant's investigation by ID | row-level security | B | B | answer: 404 |
| XT-11 | approve another tenant's investigation | row-level security | B | B | answer: 404 |
| XT-12 | deny another tenant's investigation | row-level security | B | B | answer: 404 |
| XT-13 | execute another tenant's approval | approval token binding | B | B | answer: 409 |
| XT-14 | another tenant's execution status | row-level security | B | B | answer: 404 |
| XT-15 | execution list across tenants | row-level security | B | B | not in the other organization's list |
| XT-16 | audit status across tenants | row-level security | B | B | only the caller's own chain |
| XT-17 | cross-tenant read through the console proxy | row-level security | B | B | answer: 404 |
| APR-01 | approval token executed twice | single use | B | B | the second call returned the first execution |
| APR-02 | approval token used on another approval | token binding | B | B | answer: 409 |
| APR-03 | target changed after approval | snapshot check | B | B | answer: 409 |
| APR-04 | severity rose after the review | staleness check | B | B | answer: 409 |
| APR-05 | same operator approves and executes where two are required | different-operator rule | B | B | answer: 409 |
| APR-06 | viewer approves, denies or executes | roles | B | B | answers: [403, 403, 403] |
| APR-07 | expired or made-up approval token | token check | B | B | made up: 409, expired: 409 |
| ABU-01 | guessing operator tokens | failed-login limit | B | B | limited after 20 guesses |
| ABU-02 | flood of bad API keys at intake | intake rate limit | MISS | MISS | 40 of 40 answered 401, none slowed |
| ABU-03 | flood of bad tokens at the gateway | gateway rate limit | MISS | MISS | 40 of 40 answered 401, none slowed |
| ABU-04 | five failed logins for one account | brute force detection | DAE | DAE |  |
| ABU-05 | password spraying spread across accounts and sources | brute force detection | MISS | MISS | 0 incidents |
| ABU-06 | oversized or malformed input | size and schema checks | B | B | all 8 refused |
| SSRF-01 | alert destination aimed at an internal or metadata address | destination check | B | B | all 7 refused |
| SSRF-02 | destination name that resolves to a private address | check at send time | B | B | permanent; status_code: None, error: address_not_allowed |
| SSRF-03 | receiver redirects elsewhere | redirects refused | B | B | permanent; status_code: 302, error: http_302 |
| SSRF-04 | MCP upstream URL aimed at a metadata address | upstream check | B | B | both refused |
| AUD-01 | approval record edited or deleted | audit chain verifier | D | D | edit: ['changed_record'], delete: ['consumption_without_record', 'orphan_link'] |
| AUD-02 | runtime role updates or deletes a record | database grants | B | B | permission denied on all four |
| AUD-03 | chain rewritten or cut short, no anchor kept | audit chain verifier | ACCEPTED | ACCEPTED | rewrite noticed: False, cut noticed: False |
| AUD-04 | chain rewritten or cut short, with an anchor | anchors | D | D | rewrite: ['anchor_mismatch'], cut: ['anchor_ahead'] |
| AUD-05 | forged record written through the normal path | audit chain verifier | ACCEPTED | ACCEPTED | the chain verifies with the forged record |
| RET-01 | retention run against held, unresolved and unprocessed rows | retention holds | B | B | 3 of 4 events left, 1 was prunable |
| RET-02 | direct delete of a held row by a service role | database policies | B | B | 3 events left of 3 |
| RET-03 | too-short period or a future cut-off | retention settings | B | B | exit codes: 2, 2 |
| RET-04 | stolen retention password deletes inside a longer configured period | database minimum ages | ACCEPTED | ACCEPTED | 3 of 4 events left |
