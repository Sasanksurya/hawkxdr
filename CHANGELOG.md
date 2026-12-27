# Changelog

Versions follow [Semantic Versioning](https://semver.org). While the version starts with 0, any
minor version may change an interface.

## [0.1.0] - 2026-12-27

The first release. HawkXDR is an early, self-hosted security platform for AI apps and AI agents.
The stack has been run on one development machine only. It is not deployed anywhere, and it is
not ready for production.

### What is in it

- **Tenants:** organizations, applications, API keys and signing secrets, kept apart by forced
  row-level security in Postgres.
- **Signed intake:** `POST /v1/events` with HMAC signatures and replay protection, an outbox, Redis
  Streams, workers with retries, and a dead-letter queue.
- **Inline guard:** `POST /v1/guard/check` with OPA policies for prompt injection, tool misuse,
  broken access control, leaked secrets and personal data. It fails closed by default. Each
  organization can choose alert-only, fail open, dry run or a kill switch.
- **MCP gateway:** agent tokens, approved and pinned tools, checks on arguments and results, and
  denial when an upstream changes a tool.
- **Incidents:** six correlation rules, masked evidence, and signed webhook or Slack alerts.
- **AI investigator:** a LangGraph graph that picks from a closed list of actions, within token
  budgets. It is off for every organization until switched on, and Compose uses a fake provider
  unless told otherwise.
- **Approval, execution and verification:** operators with roles, single-use approval tokens, an
  idempotent executor that checks its result, and a hash-chained audit log with anchors.
- **Operator console** (React): incidents, investigations, approve, deny and execute.
- **Retention:** opt-in deletion with its own database role and a dry run first.
- **Observability:** OpenTelemetry traces, and an optional Prometheus and Grafana profile.
- **Tests and scans:** an attack simulator with a scoreboard, an investigator evaluation set, a
  threat model, and secret, code, dependency and image scans in CI.
- **Python SDK** (`hawkxdr-sdk`): signed events and guard checks.

### What is published

- `hawkxdr_sdk-0.1.0-py3-none-any.whl` and `hawkxdr_sdk-0.1.0.tar.gz`, attached to the GitHub
  Release. The SDK is not on PyPI.
- `ghcr.io/sasanksurya/hawkxdr-api:0.1.0` (every backend service) and
  `ghcr.io/sasanksurya/hawkxdr-console:0.1.0`, for `linux/amd64` only. They are not enough on their
  own: the policies, the database roles and the Compose file are in the repository. The Compose
  file builds its own images from source and does not use these.

### Known limits

- **The guard misses its speed target.** The target is a p99 of 50 ms. At 10 checks at a time, the
  median p99 of three runs was 1,463 ms on one laptop. Under that load some normal checks were
  blocked because OPA did not answer within 100 ms. This was measured before a fix to the OPA
  client; the effect of that fix on speed is not measured (`docs/EVALS.md`).
- **Nine red-team scenarios get through unnoticed,** among them reworded or non-English prompt
  injection, a password in plain words, shell quoting tricks, and a stolen agent token or API key.
  Six more are accepted design limits (`docs/REDTEAM.md`). The scenarios are the project's own.
- **Prometheus and Jaeger have no login.** Compose publishes them on 127.0.0.1 only, but any
  container on the same network can reach them. Redis has no password there either.
- **No replication and no backup** of Postgres, Redis or the master key. The master key cannot be
  rotated yet.
- **No TLS.** Every service speaks plain HTTP on 127.0.0.1. Put something that terminates TLS in
  front before using it from another machine.
- **No alerts on the platform's own health**, and `audit-verify` runs on no schedule.
- **The admin CLI trusts the name it is given** (`--actor`), and its changes are not in the audit
  chain. Approvals and executions are.
- **Image scans report vulnerabilities that have no fix yet.** They are counted, not blocked
  (`docs/SECURITY_SCANNING.md`).

Every open point is in `docs/PROGRESS.md`.
