# MCP gateway

An agent does not call an MCP server directly. It gets a short-lived **agent token** tied to a
set of approved tools, connects to the **gateway**, and calls tools through it. On every call
the gateway checks the token, the tool's scope, the live registry and that the upstream still
matches what was approved, and only then forwards the call. Why it is built this way is in
`docs/DECISIONS.md` (Stage 4b); the registry it checks is Stage 4a.

## What is and is not checked

Checked on **every** call, in this order, default deny, fail closed:

1. The token exists, is not expired and is not revoked (read from the database, so a revoke
   applies on the next request). Refused tokens are throttled: see "Refused tokens" below.
2. The tool is in the token's scope.
3. Per-token concurrency cap.
4. `decide()` against the **live** registry: the tool is known, approved and not flagged. A
   block applies on the next call.
5. **Arguments** (cheap and local, so before anything that reads the upstream or calls OPA):
   caps on size (`MCP_ARGS_MAX_BYTES`, compact JSON in UTF-8), depth (`MCP_ARGS_MAX_DEPTH`) and
   total keys (`MCP_ARGS_MAX_KEYS`), then validation against the **pinned** input schema, never
   the upstream's live one. Only references inside the schema are followed; a remote or
   recursive reference makes the call `pinned_schema_unusable`. Errors are a code and never
   echo arguments.
6. The upstream's description and input schema still match the pin (cached for
   `MCP_PIN_CHECK_TTL_SECONDS`; a check that cannot run is a denial).
7. **Guard rules on the arguments**: the Stage 2 guard, stage `tool_call`, through the same
   path as `/v1/guard/check`: the same OPA rules, rule IDs and tags, and the organization's
   guard settings (block or alert only, fail open or closed, dry run, kill switch). The text
   sent is the string keys and values of the arguments, one per line, JSON escapes already
   decoded. The decision and its outbox row are one transaction; the content is stored as
   SHA-256 and length only. The guard's actor is the **application** and its session the
   **token** (tokens are short-lived; the application is what stays the same). A guard that
   cannot run or record denies the call (`guard_failed`); a block is `guard_blocked`.
8. The upstream is reached through the SSRF-safe transport; the answer is size-capped.
9. **Guard rules on the result**, before the agent sees it (stage 8c): see "Results" below.

**Not checked:**

- A result **past its first 256 KB**, the base64 `data` of an image or audio block and the
  `blob` of an embedded resource. They are passed on unread.
- What a tool *does*. The pin covers its name, description and input schema. An upstream that
  keeps its text and changes its behaviour is not noticed.
- Regex `pattern` keywords in a pinned schema are run as written (see the open items in
  `docs/PROGRESS.md`).

## Results

The upstream has already acted by the time its result is read. A block keeps the result from the
agent; it does not undo the call.

- **What is read:** every string of the result's content, including resource text, links,
  descriptions and `_meta`, joined one per line. Only `content` is returned to the agent.
- **How much:** at most 256 KB per result, in overlapping pieces of up to 32 KB (never more than
  `GUARD_MAX_CONTENT_BYTES`), so at most nine calls to OPA, three at a time, within
  `MCP_SCAN_TIMEOUT_SECONDS` (default 2) for all of them. A piece not answered by then is decided
  by the fail mode. A match longer than the 1 KB overlap that crosses an edge can be missed.
- **Past 256 KB** nothing is read. The whole result is passed on, the decision is recorded with
  `result_scan = 'truncated'` and the gateway logs `mcp_gateway_result_scan_truncated`. An
  upstream that wants to can put text after the cap.
- **Rules:** stage `tool_call`, the same as for arguments, because a result goes into the model
  as context for its next step. A planted instruction or a secret blocks; personal data alerts.
  A result that only *quotes* an attack, such as security training material, matches too and is
  blocked. The patterns are English and fixed, so reworded instructions pass.
- **Record:** one guard decision per result with a non-empty text (`result_scan` is `complete` or
  `truncated`; empty on every other decision), holding the SHA-256 and length of the text that was
  read, never the text. This is one more row and outbox message per allowed call.

The organization's guard settings apply as they do to arguments:

| Setting | A result that a blocking rule matches | Recorded |
|---|---|---|
| Enforcement `block` (default) | Refused: `denied: result_blocked` | `block` |
| Enforcement `alert_only` (monitor) | Passed on | `alert`, decided `block` |
| Dry run | Passed on | `allow`, decided `block` |
| Kill switch | Not evaluated; passed on | `bypassed` |
| Guard cannot answer, fail closed (default) | Refused: `result_blocked`, also under `alert_only` | `block`, `engine_error` |
| Guard cannot answer, fail open | Passed on | `allow`, `engine_error` |

If the decision cannot be recorded, the call is denied `guard_failed`. A refused result is a
denied call, so it also writes a denial event; like `guard_blocked`, `result_blocked` does not
count towards `repeated_gateway_denials`. The guard decision is what correlation sees, and its
actor is the **application**: repeated blocked results from a hostile upstream open a
`repeated_guard_blocks` incident that names the application and the token, not the upstream.
Look at the decision's tool name.

## Refused tokens

A request with a missing, oversized or unknown token is answered `401` and counted per **direct
peer address**. Past `AUTH_FAILED_RATE_PER_MINUTE` (default 20) such requests in a minute, the
answer is `429` with `Retry-After`, and they are no longer logged one by one. A valid token is
never counted, delayed or refused by this, also from the same address. `X-Forwarded-For` is not
trusted, so behind a proxy every client is one peer. The count is in Redis; if Redis cannot be
reached, refused requests stay `401` and valid tokens are served. The throttle does not make a
guess more or less likely to succeed (tokens are random); it limits work and log volume. It
opens no incident and sends no alert.

## Events and incidents

Every **denied** call writes a small row to `mcp_gateway_events` and an outbox message: organization,
application, token ID, server, tool, reason code and argument size. Never arguments, results,
tokens or URLs. **Allowed calls write no event**: they are in metrics and spans, and in a guard
decision where the guard ran, so a busy agent cannot fill the outbox that backs intake's 503.
The write is best effort, so a failure is logged and the denial stands, with one exception:
`upstream_changed` is written **in the same transaction as the block** (see below).
`too_many_calls` writes no event.

Correlation rules (Stage 3a engine, plugins in `incidents/rules/`):

- `repeated_gateway_denials`: 5 denials within 10 minutes (`MCP_DENIAL_INCIDENT_THRESHOLD`,
  `MCP_DENIAL_INCIDENT_WINDOW_SECONDS`) by the same token or application, **security codes only**:
  `out_of_scope`, `blocked`, `flagged`, `unknown_server`, `unknown_tool`, `invalid_tool_name`,
  `invalid_arguments`, `arguments_too_large`, `arguments_too_deep`, `arguments_too_many_keys`.
  Infrastructure codes and `guard_blocked` never count, so an upstream outage opens no incident.
- `mcp_rug_pull`: one `upstream_changed` event is a **critical** incident, grouped by server.
- A guard block on arguments is a guard decision, so `repeated_guard_blocks` and
  `critical_single_match` apply unchanged (`guard_blocked` is left out of the gateway rule, so
  there is one incident, not two).

Incidents carry OWASP LLM Top 10 2025, OWASP Agentic Top 10 2026 and MITRE ATLAS tags from the
guard's registry, use the Stage 3b masking, and are alerted by Stage 3c with the token, application
and server pseudonymized.

```bash
hawkxdr-admin mcp-gateway-denials --org-id $ORG [--hours 24] [--app-id $APP]   # codes and counts only
```

## Set up an upstream

All with `hawkxdr-admin` (in Compose, for upstream commands use the gateway container, which
may reach upstreams: `docker compose exec mcp-gateway hawkxdr-admin ...`).

```bash
hawkxdr-admin mcp-server-add --org-id $ORG --app-id $APP --name files
```

Server names are ASCII `[A-Za-z0-9_.-]`, must **not contain `__` or end in `_`** (the gateway
names tools `<server>__<tool>`).

The URL and an optional auth header are secrets. They are never arguments: give them on stdin
(URL on the first line, header value on the second) or by the **name** of an environment
variable. They are stored encrypted (AES-256-GCM, bound to organization, server and field); the
list shows the host only.

```bash
printf '%s\n%s\n' "$UPSTREAM_URL" "$UPSTREAM_KEY" | hawkxdr-admin mcp-server-connect \
  --org-id $ORG --server-id $SERVER --url-stdin --auth-header X-Api-Key --auth-value-stdin
hawkxdr-admin mcp-server-connect --org-id $ORG --server-id $SERVER --url-env UPSTREAM_URL
```

The URL must be `https` on port 443, with no credentials in it, and must resolve only to public
addresses. `MCP_ALLOW_INSECURE_UPSTREAMS=true` (dev only) allows `http`, other ports and
loopback or private addresses; cloud metadata and link-local addresses stay refused. The auth
header name must match `[A-Za-z][A-Za-z0-9-]{0,63}` and not be `Host`, `Content-Length`,
`Transfer-Encoding`, `Connection`, `Upgrade`, `Cookie`, `Proxy-*`, `Mcp-*` or one of the other
names the transport or protocol sets itself.

Then read the upstream's tools, review them and approve, as in Stage 4a:

```bash
hawkxdr-admin mcp-sync-live --org-id $ORG --server-id $SERVER --actor ana
hawkxdr-admin mcp-tools-list --org-id $ORG --server-id $SERVER
hawkxdr-admin mcp-diff --org-id $ORG --tool-id $TOOL            # review text and hashes
hawkxdr-admin mcp-approve --org-id $ORG --tool-id $TOOL --actor ana \
  --description-hash <hash> --schema-hash <hash>
```

`mcp-sync-live` fails closed: if the upstream cannot be reached, answers something unusable
(a bad tool, over 500 tools, over 10 pages, duplicate names) or is refused by the transport, it
exits 1 and **changes nothing**. A tool whose text changed becomes `blocked`, as in a file sync.

## Agent tokens

Issue one with the application's own API key and signed request. The key needs the scope
**`agent_token:issue`**. Existing keys do not have it: scopes are fixed when a key is made, so
**issue a new key** (`issue-api-key --scope agent_token:issue ...`) as you did for
`guard:check`, and revoke the old one when nothing uses it.

```
POST /v1/agent-tokens          (signed like /v1/guard/check)
{"tools": ["files__read_file", "files__list_dir"], "ttl_seconds": 600}
→ 200 {"token_id": "...", "token": "hxa_...", "expires_at": "...", "tools": [...]}
```

- Each tool must be **approved and unflagged for this application right now**; otherwise 422
  with `reasons` (`pending_review`, `blocked`, `flagged`, `unknown_tool`, `unknown_server`, ...).
  The token's scope can only be a subset of what the registry allows.
- `ttl_seconds` defaults to `AGENT_TOKEN_DEFAULT_TTL_SECONDS` (900) and may not exceed
  `AGENT_TOKEN_MAX_TTL_SECONDS` (3600); a longer request is refused (422), not shortened.
- An application may hold `AGENT_TOKEN_MAX_ACTIVE_PER_APP` (100) unexpired, unrevoked tokens;
  past that, 429.
- The token is shown **once**. Only its SHA-256 is stored. The format `hxa_<org>_<prefix>_<secret>`
  is recognizable by secret scanners. It is never logged.

```bash
hawkxdr-admin agent-token-list --org-id $ORG [--app-id $APP]   # prefix, tools, times, state
hawkxdr-admin agent-token-revoke --org-id $ORG --token-id $ID --actor ana
```

## Run and use the gateway

`docker compose up` starts `mcp-gateway` on `127.0.0.1:8100` (`hawkxdr-mcp-gateway`). It is
**stateless**: no session lives in the process, so replicas need no sticky routing.

An agent connects over Streamable HTTP to `http://<gateway>:8100/mcp` with
`Authorization: Bearer <token>`:

- `tools/list` returns only tools that are in the token's scope **and** currently allowed,
  named `<server>__<tool>`, with the **pinned** description and schema. Nothing the upstream
  says at that moment is returned.
- `tools/call` forwards an allowed call. A refusal is a tool result with `isError: true` and the
  text `denied: <code>`; a bad token is HTTP 401 with the same body whatever was wrong with it.

Codes: `out_of_scope`, `invalid_tool_name`, `unknown_server`, `unknown_tool`, `pending_review`,
`blocked`, `flagged`, `scope_mismatch`, `invalid_arguments`, `arguments_too_large`,
`arguments_too_deep`, `arguments_too_many_keys`, `pinned_schema_unusable`, `upstream_changed`,
`tool_missing_upstream`, `pin_check_failed`, `guard_blocked`, `guard_failed`, `result_blocked`,
`upstream_<reason>` (`timeout`, `connect_error`, `redirect_refused`,
`address_not_allowed`, `response_too_large`, `no_connection`, `secret_unreadable`, ...),
`result_too_large`, `too_many_calls`, `internal_error`.

## The rug-pull window

The gateway reads the upstream's tool list at most once per `MCP_PIN_CHECK_TTL_SECONDS`
(default 30) per server and process, and compares each pinned tool's description and schema hash
with it. A change blocks the tool in the registry and denies the call (`upstream_changed`).
The block, its change record and its `upstream_changed` event commit in **one transaction**: if
the event cannot be written, nothing is blocked, the call is denied `pin_check_failed`, and
the next call reads the upstream again and retries. If the read fails, calls are denied
(`pin_check_failed`). **An upstream that changes right
after a check is not noticed until the cache expires**: calls in that window reach the changed
tool. Lower the TTL to shrink it (each expiry costs one extra upstream read per server).

## Privacy

Tool arguments and results are checked by the guard and passed through; they are never logged,
stored or put on a span (the guard stores SHA-256 and length only). Logs and
spans carry organization, application, server, tool, token ID, decision code,
sizes, the argument and guard decision, and latency. Metrics carry only the decision code and
the argument and guard decision: no organization, server or tool. The token, the upstream URL and the auth header never appear in a log, a
span, an exception or a listing. Upstream responses are untrusted data: size-capped (default
1 MiB), timed out, and never followed through a redirect.

The metrics (`hawkxdr.mcp_gateway.calls`, `hawkxdr.mcp_gateway.call_duration`) are exported
with `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`, as for every metric (`OBSERVABILITY.md`).

## Settings

Names only; defaults are in `.env.example`'s comments and `core/settings.py`:
`MCP_ALLOW_INSECURE_UPSTREAMS`, `MCP_UPSTREAM_CONNECT_TIMEOUT_SECONDS`,
`MCP_UPSTREAM_TOTAL_TIMEOUT_SECONDS`, `MCP_UPSTREAM_MAX_RESPONSE_BYTES`, `MCP_PIN_CHECK_TTL_SECONDS`,
`MCP_GATEWAY_HOST`, `MCP_GATEWAY_PORT`, `MCP_GATEWAY_MAX_BODY_BYTES`,
`MCP_GATEWAY_MAX_CONCURRENT_PER_TOKEN`, `MCP_GATEWAY_LAST_USED_INTERVAL_SECONDS`,
`MCP_ARGS_MAX_BYTES` (not above `GUARD_MAX_CONTENT_BYTES`), `MCP_ARGS_MAX_DEPTH`, `MCP_ARGS_MAX_KEYS`,
`MCP_DENIAL_INCIDENT_THRESHOLD`, `MCP_DENIAL_INCIDENT_WINDOW_SECONDS` (read by the workers),
`MCP_SCAN_TIMEOUT_SECONDS` (also the budget for one result), `AUTH_FAILED_RATE_PER_MINUTE`,
`REDIS_URL`, `REDIS_TIMEOUT_SECONDS`, and the guard's `OPA_TIMEOUT_SECONDS`, `GUARD_SETTINGS_CACHE_SECONDS`, `GUARD_MAX_CONTENT_BYTES`,
`AGENT_TOKEN_DEFAULT_TTL_SECONDS`, `AGENT_TOKEN_MAX_TTL_SECONDS`, `AGENT_TOKEN_MAX_ACTIVE_PER_APP`.

## Verify

```bash
cd backend && uv run pytest tests/test_mcp_gateway.py tests/test_mcp_gateway_guard.py tests/test_mcp_gateway_incidents.py
make up && make gate     # the last eight checks are the gateway's
```
