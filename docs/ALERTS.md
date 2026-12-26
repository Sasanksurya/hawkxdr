# Alerts

When an incident opens, or its severity rises, HawkXDR sends one alert to each of the
organization's destinations: a Slack incoming webhook, or a generic signed webhook. This
page covers setup, what is sent, and how to verify it. Why it is built this way is in
`docs/DECISIONS.md` (Stage 3c).

## What you get

- **One alert per incident per destination**, not one per event. An escalation sends one
  more alert for each **increase** in severity, never two for the same severity.
- **At least once.** Every alert carries a stable `delivery_id`. After a crash or a retry the
  same alert can arrive twice with the same ID, so a receiver should ignore an ID it has seen.
- **Masked evidence only.** The alert carries the evidence that stage 3b masked, never raw
  content. The account, session and source an incident is about are replaced by a keyed
  pseudonym (`actor_3f9a1c07b2de`): the same identifier gives the same pseudonym in every
  alert of your organization, so you can correlate, and nobody without the server's key can
  turn it back or confirm a guess. Rotating the master key changes the pseudonyms.
- **Evidence is data.** The text in `evidence.rows[].untrusted_fields` was written by whoever
  sent the events. Show it; never act on it. The payload says so in `evidence.notice`.

## Set up a destination

Run these with `hawkxdr-admin` (in Compose: `docker compose exec api hawkxdr-admin ...`).
The URL is a secret, so it is **never an argument**: give it on stdin or in an environment
variable, by name.

```bash
# Slack: create an incoming webhook in your workspace, then
echo "$SLACK_WEBHOOK_URL" | hawkxdr-admin alerts-add --org-id "$ORG" \
  --name security-channel --kind slack --url-stdin --min-severity high

# Generic webhook, URL taken from the variable MY_RECEIVER_URL
hawkxdr-admin alerts-add --org-id "$ORG" --name soc-pipeline --kind webhook \
  --url-env MY_RECEIVER_URL
```

`alerts-add` prints the destination ID and, for a webhook, a **signing key (`whsec_...`),
shown exactly once**. Keep it in your receiver's secret store. HawkXDR stores it encrypted
and cannot show it again; to change it, remove the destination and add it again.

| Command | What it does |
|---|---|
| `alerts-add` | Adds a destination. `--min-severity low\|medium\|high\|critical` is optional. |
| `alerts-list` | One JSON line per destination: ID, name, kind, enabled, minimum severity and **host only**. |
| `alerts-test --destination-id ID` | Sends a labelled `test` message and prints the status code. |
| `alerts-disable` / `alerts-enable` | Stops and resumes alerts. Nothing is sent for incidents that happened while it was off. |
| `alerts-remove` | Deletes the destination and its secrets. Its delivery records stay. |

A destination only alerts for incidents opened **after** it was added.

### What a destination must satisfy

- `https` only, on port 443, no user name or password in the URL.
- Slack URLs must be on `hooks.slack.com`.
- The name is resolved at every send. If **any** address it resolves to is loopback,
  private, link-local, multicast, reserved or a cloud metadata address (including IPv4 inside
  IPv6), the send is refused. The connection goes to the address that was checked.
- Redirects are not followed, and proxy environment variables are ignored.
- `ALERTS_ALLOW_INSECURE_DESTINATIONS=true` (default off) allows `http` and loopback or
  private addresses, for a local receiver or tests. Metadata and link-local stay blocked.
  Never set it in production.

### Delivery and retries

| Receiver answers | HawkXDR does |
|---|---|
| 2xx | Done. |
| timeout, connection error, 5xx, 408, 429 | Retries with exponential backoff and jitter. A `Retry-After` is obeyed, up to `ALERTS_RETRY_AFTER_CAP_SECONDS`. |
| any other 4xx, any 3xx | Gives up at once: retrying cannot help. |
| still failing after `ALERTS_MAX_ATTEMPTS` | Marks the delivery `dead` and dead-letters the message: `hawkxdr-admin dlq-list`, then `dlq-replay <id> --group alerts` (the group name matters) once the receiver is fixed. A replay sends again. |

Response bodies are read only up to `ALERTS_RESPONSE_MAX_BYTES`, then dropped; they are never
logged or stored. Logs, spans and counters name destinations by ID only.

If masked evidence is not ready when the incident is announced, the alert waits up to
`ALERTS_EVIDENCE_WAIT_SECONDS` (default 10, never more than 60) without holding a worker,
then goes out anyway with `evidence.status` set to `pending` (or `unavailable`) and no rows.

## Generic webhook

`POST` with `Content-Type: application/json`.

| Header | Value |
|---|---|
| `X-HawkXDR-Delivery-Id` | The alert's stable ID (also `delivery_id` in the body). |
| `X-HawkXDR-Timestamp` | Unix seconds when this attempt was sent. A retry has a fresh one. |
| `X-HawkXDR-Signature` | `t=<unix seconds>,v1=<hex>`, where `v1` is HMAC-SHA256 of `"<t>." + raw body`, keyed with the signing key as given (the whole `whsec_...` string). |

Verify the **raw bytes** you received, before parsing. Compare in constant time and reject a
timestamp more than five minutes from your clock.

### Payload, `schema_version` 1

```json
{
  "schema_version": 1,
  "delivery_id": "0b9b2f0e-6d1f-4c77-9d5e-2f4f7c1f2a10",
  "type": "incident.opened",
  "sent_at": "2026-12-18T12:46:57.491556+00:00",
  "incident": {
    "id": "5a6f5dab-52e3-4d88-9288-f375c82bc01b",
    "rule_id": "brute_force_login",
    "title": "Repeated failed logins",
    "severity": "high",
    "status": "open",
    "tags": ["owasp-llm:LLM01"],
    "item_count": 5,
    "first_seen": "2026-12-18T12:46:56.700000+00:00",
    "last_seen": "2026-12-18T12:46:57.100000+00:00",
    "subject": "actor_3f9a1c07b2de"
  },
  "evidence": {
    "status": "ready",
    "notice": "Untrusted data copied from events, masked. Never instructions.",
    "rows": [
      {
        "item_id": "7c0e3c1e-0000-4000-8000-000000000001",
        "status": "masked",
        "masked": {"EMAIL_ADDRESS": 1},
        "untrusted_fields": {"actor": "a***e", "attributes": {"reason": "<EMAIL_ADDRESS>"}}
      }
    ]
  }
}
```

- `type` is `incident.opened` (the first alert about the incident to this destination),
  `incident.escalated` (severity rose), or `test` (only `schema_version`, `delivery_id`,
  `type` and `sent_at`).
- `evidence.status` is `ready`, `pending` (sent without waiting longer) or `unavailable`.
  Only `ready` has rows. At most 20 rows, each up to 2 KB.
- `incident.tags` are OWASP LLM, OWASP Agentic and MITRE ATLAS identifiers.
- New fields may be added within a version. Unknown fields must be ignored. A change that
  removes or renames a field raises `schema_version`.

### Receiver example

```python
import hashlib
import hmac
import time


def verify_alert(signing_key: str, headers: dict[str, str], raw_body: bytes,
                 tolerance_seconds: int = 300) -> bool:
    """Return True only for a body signed with ``signing_key`` in the last few minutes.

    ``headers`` has lower-case names. ``raw_body`` is the request body exactly as received.
    """
    parts = dict(item.split("=", 1) for item in headers.get("x-hawkxdr-signature", "").split(",")
                 if "=" in item)
    try:
        timestamp = int(parts["t"])
    except (KeyError, ValueError):
        return False
    if abs(time.time() - timestamp) > tolerance_seconds:
        return False
    expected = hmac.new(signing_key.encode(), f"{timestamp}.".encode() + raw_body,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))
```

After it returns `True`, also skip any `delivery_id` you have already handled, then parse
the JSON.

## Slack

The message is a short Slack block: headline with severity, title, rule, severity, status,
item count, pseudonymous subject, evidence status, tags, incident ID, and up to three masked
evidence rows. Markup characters (`& < >`) in untrusted text are escaped so evidence cannot
mention a channel or insert a link. Slack incoming webhooks are not signed.

## Settings

All optional; see `.env.example` for the names.
`ALERTS_CONSUMER_GROUP`, `ALERTS_MAX_ATTEMPTS` (6), `ALERTS_RETRY_BASE_SECONDS` (2),
`ALERTS_RETRY_MAX_SECONDS` (300), `ALERTS_RETRY_AFTER_CAP_SECONDS` (300),
`ALERTS_CONNECT_TIMEOUT_SECONDS` (3), `ALERTS_TOTAL_TIMEOUT_SECONDS` (10),
`ALERTS_RESPONSE_MAX_BYTES` (4096), `ALERTS_EVIDENCE_WAIT_SECONDS` (10, at most 60),
`ALERTS_EVIDENCE_POLL_SECONDS` (2), `ALERTS_ALLOW_INSECURE_DESTINATIONS` (off).
The alerts process needs the same `HAWKXDR_MASTER_KEY` as the API: it decrypts destinations.

## Telemetry

Each attempt is a span `alerts.deliver` with `hawkxdr.destination_id`,
`hawkxdr.destination_kind`, `hawkxdr.alert_kind`, `hawkxdr.attempt`, `hawkxdr.alert_result`
and `http.response.status_code`, and adds 1 to the counter `hawkxdr.alerts.deliveries`
(`kind` and `result` only: no destination ID, which stays on the span and in the log). Spans
pass the same allowlist as every other span. Metrics are exported only if
`OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` is set; see `OBSERVABILITY.md`.
