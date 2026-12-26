"""Configuration, read from environment variables only.

Each process loads just the settings it needs, so the API never holds the
migration (owner) credentials. A missing required variable raises at start-up.
"""

import math
import re
from pathlib import Path
from typing import Literal, Self

from pydantic import AnyHttpUrl, Field, RedisDsn, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class _EnvSettings(BaseSettings):
    # hide_input_in_errors: a start-up error must not print connection passwords.
    model_config = SettingsConfigDict(
        env_ignore_empty=True, extra="ignore", frozen=True, hide_input_in_errors=True
    )


class LoggingSettings(_EnvSettings):
    """Logging configuration."""

    log_level: LogLevel = "INFO"


class TracingSettings(_EnvSettings):
    """Whether to export traces and metrics. The SDK reads the other ``OTEL_*`` names."""

    otel_sdk_disabled: bool = False
    otel_exporter_otlp_endpoint: str | None = None
    otel_exporter_otlp_traces_endpoint: str | None = None
    otel_exporter_otlp_metrics_endpoint: str | None = None
    otel_metrics_exporter: str | None = None
    otel_service_name: str | None = None

    @property
    def enabled(self) -> bool:
        """Tracing needs somewhere to send spans."""
        endpoint = self.otel_exporter_otlp_endpoint or self.otel_exporter_otlp_traces_endpoint
        return bool(endpoint) and not self.otel_sdk_disabled

    @property
    def metrics_enabled(self) -> bool:
        """Metrics need an endpoint of their own; the exporter ``none`` turns them off."""
        if self.otel_sdk_disabled or self.otel_metrics_exporter == "none":
            return False
        return bool(self.otel_exporter_otlp_metrics_endpoint)


class DatabaseSettings(LoggingSettings):
    """Runtime database access as the ``hawkxdr_app`` role."""

    database_url: SecretStr = Field(min_length=1)
    db_pool_size: int = Field(default=5, ge=1)
    db_max_overflow: int = Field(default=10, ge=0)


class CryptoSettings(_EnvSettings):
    """The master key that encrypts stored signing secrets."""

    hawkxdr_master_key: SecretStr
    hawkxdr_master_key_version: int = Field(default=1, ge=1)

    @field_validator("hawkxdr_master_key")
    @classmethod
    def _is_256_bit_hex(cls, value: SecretStr) -> SecretStr:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value.get_secret_value()):
            raise ValueError("must be 64 hexadecimal characters")
        return value

    @property
    def master_key(self) -> bytes:
        """The raw 32-byte key."""
        return bytes.fromhex(self.hawkxdr_master_key.get_secret_value())


class EventBusSettings(LoggingSettings):
    """The event bus. Every process that touches it must use the same values."""

    redis_url: RedisDsn
    redis_timeout_seconds: float = Field(default=2.0, gt=0)
    event_stream: str = Field(default="hawkxdr:events", min_length=1)
    event_consumer_group: str = Field(default="workers", min_length=1)
    # Above this length, consumed entries are trimmed. Unconsumed ones never are.
    event_stream_maxlen: int = Field(default=100_000, ge=1)
    # Backlog (undelivered, pending and waiting to retry) at which intake returns 503.
    backlog_intake_limit: int = Field(default=50_000, ge=1)
    # Backlog at which the relay stops publishing.
    backlog_relay_limit: int = Field(default=80_000, ge=1)

    @model_validator(mode="after")
    def _limits_are_ordered(self) -> Self:
        if not self.backlog_intake_limit <= self.backlog_relay_limit < self.event_stream_maxlen:
            raise ValueError(
                "require BACKLOG_INTAKE_LIMIT <= BACKLOG_RELAY_LIMIT < EVENT_STREAM_MAXLEN"
            )
        return self


class GuardSettings(_EnvSettings):
    """The inline guard and the OPA server that decides for it."""

    opa_url: AnyHttpUrl
    # One decision, including waiting for a pooled connection.
    opa_timeout_seconds: float = Field(default=0.1, gt=0, le=10)
    # How long a tenant's guard settings are reused: the longest a change takes to apply.
    guard_settings_cache_seconds: float = Field(default=5.0, gt=0, le=300)
    # Larger content is blocked by policy.
    guard_max_content_bytes: int = Field(default=32_768, ge=1)
    # Larger requests are refused with 413 before anything reads them.
    guard_max_body_bytes: int = Field(default=262_144, ge=1)

    @model_validator(mode="after")
    def _oversized_content_reaches_the_policy(self) -> Self:
        if self.guard_max_content_bytes >= self.guard_max_body_bytes:
            raise ValueError("GUARD_MAX_CONTENT_BYTES must be below GUARD_MAX_BODY_BYTES")
        return self


class GatewayDenialSettings(_EnvSettings):
    """When repeated gateway denials become an incident. Read by the correlation rule."""

    # N security denials by one token or application within the window open an incident.
    mcp_denial_incident_threshold: int = Field(default=5, ge=2, le=1000)
    mcp_denial_incident_window_seconds: int = Field(default=600, ge=10, le=86_400)


class PasswordSprayingSettings(_EnvSettings):
    """When failed logins across accounts become an incident. Read by the correlation rule."""

    # N different accounts of one application failing to log in within the window.
    password_spraying_threshold: int = Field(default=15, ge=2, le=1000)
    password_spraying_window_seconds: int = Field(default=300, ge=10, le=86_400)


class InvestigatorSettings(_EnvSettings):
    """Limits of one AI investigation, the model provider and the default budgets.

    The CLI and the worker read these. Only the *name* of the API key's variable is a setting.
    """

    # The investigator's whole input: header plus masked evidence. Rows beyond it are left out.
    investigator_max_context_bytes: int = Field(default=16_384, ge=4096, le=65_536)
    # A model that has not answered by then fails closed to a human. This covers the provider's
    # own retries of 429 and 5xx answers.
    investigator_model_timeout_seconds: float = Field(default=30.0, gt=0, le=300)

    # ``fake`` makes no network call. ``groq`` and ``ollama`` send masked incident data out of
    # the platform, and only for organizations that were switched on.
    investigator_provider: Literal["fake", "groq", "ollama"] = "fake"
    investigator_groq_model: str = Field(default="openai/gpt-oss-120b", min_length=1)
    investigator_ollama_model: str = Field(default="llama3.1", min_length=1)
    # The NAME of the environment variable that holds the Groq key. Read once at start.
    investigator_groq_api_key_env: str = Field(
        default="GROQ_API_KEY", pattern=r"^[A-Z][A-Z0-9_]{0,63}$"
    )
    investigator_ollama_url: str | None = None
    # Off in production. On, plain http is allowed, to localhost only.
    investigator_allow_insecure_ollama: bool = False
    investigator_connect_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    investigator_response_max_bytes: int = Field(default=262_144, ge=1_024, le=4_194_304)
    # Every request asks for at most this many output tokens, and the budget reserves it.
    investigator_max_output_tokens: int = Field(default=1_024, ge=64, le=8_192)
    # Retries of a 429 or 5xx answer inside one model call.
    investigator_http_retries: int = Field(default=2, ge=0, le=5)
    investigator_http_retry_base_seconds: float = Field(default=1.0, gt=0, le=30)
    investigator_retry_after_cap_seconds: float = Field(default=10.0, gt=0, le=60)

    # Defaults for organizations without their own limits. Free tiers are small: tune these.
    investigator_default_daily_tokens: int = Field(default=100_000, ge=0)
    investigator_default_hourly_requests: int = Field(default=20, ge=0)
    # A safety net for all organizations together, per UTC day.
    investigator_global_daily_tokens: int = Field(default=500_000, ge=0)

    @model_validator(mode="after")
    def _provider_is_configured(self) -> Self:
        if self.investigator_provider == "ollama" and not self.investigator_ollama_url:
            raise ValueError("INVESTIGATOR_OLLAMA_URL is required for the ollama provider")
        return self


class McpScanSettings(_EnvSettings):
    """The admin CLI's scan of MCP tool text with the guard policy."""

    opa_url: AnyHttpUrl
    # A scan reads up to 64 KB, far more than a guard check, so it gets longer than one.
    mcp_scan_timeout_seconds: float = Field(default=2.0, gt=0, le=30)


class AgentTokenSettings(_EnvSettings):
    """How long agent tokens live and how many an application may hold."""

    agent_token_default_ttl_seconds: int = Field(default=900, ge=30, le=86_400)
    # A request for a longer life is refused, not shortened.
    agent_token_max_ttl_seconds: int = Field(default=3600, ge=30, le=86_400)
    # Unexpired, unrevoked tokens per application; the next issue gets 429.
    agent_token_max_active_per_app: int = Field(default=100, ge=1, le=100_000)

    @model_validator(mode="after")
    def _default_within_max(self) -> Self:
        if self.agent_token_default_ttl_seconds > self.agent_token_max_ttl_seconds:
            raise ValueError("AGENT_TOKEN_DEFAULT_TTL_SECONDS must not exceed the maximum")
        return self


class AuthThrottleSettings(_EnvSettings):
    """Throttling of refused API keys and agent tokens, at intake and at the gateway."""

    # Refused credentials per minute from one direct peer address before the answer is 429.
    # A valid credential is never counted.
    auth_failed_rate_per_minute: int = Field(default=20, ge=1, le=100_000)


class OperatorSettings(_EnvSettings):
    """Lifetimes of operator and approval tokens, and the operator API's rate limits."""

    operator_token_default_ttl_seconds: int = Field(default=28_800, ge=60, le=2_592_000)
    # A request for a longer life is refused, not shortened.
    operator_token_max_ttl_seconds: int = Field(default=604_800, ge=60, le=2_592_000)
    approval_token_default_ttl_seconds: int = Field(default=600, ge=30, le=86_400)
    approval_token_max_ttl_seconds: int = Field(default=3600, ge=30, le=86_400)
    # Per operator token and minute: reads (list, show) and decisions (approve, deny).
    operator_rate_reads_per_minute: int = Field(default=120, ge=1, le=100_000)
    operator_rate_decisions_per_minute: int = Field(default=10, ge=1, le=100_000)
    # Failed operator authentications per minute from one direct peer address.
    operator_rate_failed_auth_per_minute: int = Field(default=20, ge=1, le=100_000)
    # The audit self-check walks a whole chain: its limit is per organization, and a longer
    # chain than the maximum is not walked in a request (use `hawkxdr-admin audit-verify`).
    operator_rate_audit_per_minute: int = Field(default=6, ge=1, le=1_000)
    audit_status_max_records: int = Field(default=5000, ge=1, le=100_000)

    @model_validator(mode="after")
    def _defaults_within_max(self) -> Self:
        if self.operator_token_default_ttl_seconds > self.operator_token_max_ttl_seconds:
            raise ValueError("OPERATOR_TOKEN_DEFAULT_TTL_SECONDS must not exceed the maximum")
        if self.approval_token_default_ttl_seconds > self.approval_token_max_ttl_seconds:
            raise ValueError("APPROVAL_TOKEN_DEFAULT_TTL_SECONDS must not exceed the maximum")
        return self


class AlertSendSettings(_EnvSettings):
    """How alerts are sent. The admin CLI reads these too, to check and test a destination."""

    # Off in production. On, it allows http and loopback or private addresses, so a local
    # receiver can be used. Cloud metadata and link-local addresses stay blocked.
    alerts_allow_insecure_destinations: bool = False
    alerts_connect_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    alerts_total_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    # Longer responses are cut off. They are never stored or logged.
    alerts_response_max_bytes: int = Field(default=4096, ge=1, le=1_048_576)

    @model_validator(mode="after")
    def _connect_fits_in_total(self) -> Self:
        if self.alerts_connect_timeout_seconds > self.alerts_total_timeout_seconds:
            raise ValueError("ALERTS_CONNECT_TIMEOUT_SECONDS must not exceed the total timeout")
        return self


class ExecutorSettings(_EnvSettings):
    """Executing an approval, verifying it, and alerting when verification fails (stage 6b)."""

    # The longest verify waits for a cache to expire. It must cover the guard settings cache
    # lifetime plus the margin (ApiSettings checks), so verify never runs before a stale entry
    # could still be served.
    executor_verify_max_wait_seconds: float = Field(default=30.0, ge=1, le=600)
    # Added to the cache lifetime: clock granularity and a read that began just before commit.
    executor_verify_margin_seconds: float = Field(default=1.0, ge=0, le=60)
    # Sends of a verify_failed alert to one destination, with a pause between tries.
    executor_alert_attempts: int = Field(default=3, ge=1, le=10)
    executor_alert_retry_seconds: float = Field(default=1.0, ge=0, le=30)
    # Refuse an execution by the operator who approved it. Off by default: an organization with
    # one approver could never execute.
    executor_require_different_operator: bool = False


class ApiSettings(
    DatabaseSettings,
    CryptoSettings,
    EventBusSettings,
    GuardSettings,
    AgentTokenSettings,
    OperatorSettings,
    ExecutorSettings,
    AlertSendSettings,
    AuthThrottleSettings,
):
    """Settings for the HTTP API process."""

    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    # Server processes. One runs on one core; each has its own pools and caches.
    api_workers: int = Field(default=1, ge=1, le=64)
    readiness_timeout_seconds: float = Field(default=2.0, gt=0)
    shutdown_timeout_seconds: int = Field(default=20, ge=1)
    intake_max_body_bytes: int = Field(default=1_048_576, ge=1)
    intake_max_batch_events: int = Field(default=100, ge=1, le=1000)
    intake_max_attributes_bytes: int = Field(default=16_384, ge=2)
    signature_tolerance_seconds: int = Field(default=300, ge=1, le=3600)
    backlog_cache_seconds: float = Field(default=1.0, ge=0)
    backpressure_retry_after_seconds: int = Field(default=5, ge=1)
    # Unpublished outbox rows at which intake returns 503, so a stopped relay is noticed.
    outbox_intake_limit: int = Field(default=50_000, ge=1, le=10_000_000)

    @model_validator(mode="after")
    def _verify_waits_out_the_guard_cache(self) -> Self:
        needed = self.guard_settings_cache_seconds + self.executor_verify_margin_seconds
        if self.executor_verify_max_wait_seconds < needed:
            raise ValueError(
                "EXECUTOR_VERIFY_MAX_WAIT_SECONDS must be at least GUARD_SETTINGS_CACHE_SECONDS "
                "plus EXECUTOR_VERIFY_MARGIN_SECONDS"
            )
        return self


class _ProcessSettings(DatabaseSettings, EventBusSettings):
    shutdown_timeout_seconds: float = Field(default=20.0, gt=0)
    # Touched by the main loop; the container healthcheck reads its age.
    heartbeat_file: Path = Path("/tmp/hawkxdr-heartbeat")  # noqa: S108


class RelaySettings(_ProcessSettings):
    """Settings for the outbox relay. ``DATABASE_URL`` uses the ``hawkxdr_relay`` role."""

    relay_batch_size: int = Field(default=100, ge=1, le=10_000)
    relay_poll_interval_seconds: float = Field(default=0.2, gt=0)
    relay_backoff_base_seconds: float = Field(default=0.5, gt=0)
    relay_backoff_max_seconds: float = Field(default=30.0, gt=0)
    outbox_retention_seconds: int = Field(default=604_800, ge=0)
    outbox_cleanup_interval_seconds: float = Field(default=300.0, gt=0)
    # The other consumer groups, read only to report their backlog as a metric.
    alerts_consumer_group: str = Field(default="alerts", min_length=1)
    investigator_consumer_group: str = Field(default="investigator", min_length=1)


class WorkerSettings(_ProcessSettings):
    """Settings for a worker process."""

    worker_concurrency: int = Field(default=10, ge=1, le=1000)
    # With the delays below, a failing message is retried for 4 to 8 minutes before it
    # is dead-lettered, so a short dependency outage does not fill the queue.
    worker_max_attempts: int = Field(default=14, ge=1)
    worker_retry_base_seconds: float = Field(default=1.0, gt=0)
    worker_retry_max_seconds: float = Field(default=60.0, gt=0)
    worker_handler_timeout_seconds: float = Field(default=15.0, gt=0)
    # A message idle this long belonged to a crashed worker and is taken over.
    worker_claim_idle_seconds: float = Field(default=60.0, gt=0)
    worker_block_seconds: float = Field(default=1.0, gt=0)
    # While Postgres or Redis is down, consumption pauses and is probed this often.
    worker_outage_backoff_base_seconds: float = Field(default=0.5, gt=0)
    worker_outage_backoff_max_seconds: float = Field(default=10.0, gt=0)
    worker_probe_timeout_seconds: float = Field(default=2.0, gt=0)

    @model_validator(mode="after")
    def _every_task_can_get_a_connection(self) -> Self:
        # Waiting for a connection would count against the handler timeout.
        if self.worker_concurrency > self.db_pool_size + self.db_max_overflow:
            raise ValueError("WORKER_CONCURRENCY must not exceed DB_POOL_SIZE + DB_MAX_OVERFLOW")
        return self

    @model_validator(mode="after")
    def _slow_work_is_not_reclaimed(self) -> Self:
        if self.worker_claim_idle_seconds <= self.worker_handler_timeout_seconds:
            raise ValueError("WORKER_CLAIM_IDLE_SECONDS must exceed WORKER_HANDLER_TIMEOUT_SECONDS")
        return self


class MigrationSettings(_EnvSettings):
    """Schema owner access, used by Alembic and partition maintenance."""

    migration_database_url: SecretStr = Field(min_length=1)


class AuditSettings(LoggingSettings):
    """The audit commands: read-only database access and the anchor key. Nothing else.

    Deliberately no master key and no ``DATABASE_URL``: ``audit-verify`` and ``audit-anchor`` run
    where neither exists, and ``AUDIT_DATABASE_URL`` and ``AUDIT_ANCHOR_KEY`` are given to no other
    service (a gate check reads the other services' environments).
    """

    audit_database_url: SecretStr = Field(min_length=1)
    """The ``hawkxdr_audit`` role: ``SELECT`` on the audit tables only."""
    audit_anchor_key: SecretStr | None = None
    """A key of its own (64 hex characters), never the master key. Needed to write or check
    anchors."""
    audit_anchor_interval_seconds: float = Field(default=300.0, ge=1)

    @field_validator("audit_anchor_key")
    @classmethod
    def _anchor_key_is_256_bit_hex(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", value.get_secret_value()):
            raise ValueError("must be 64 hexadecimal characters")
        return value

    @property
    def anchor_key(self) -> bytes | None:
        """The raw 32-byte anchor key, if set."""
        if self.audit_anchor_key is None:
            return None
        return bytes.fromhex(self.audit_anchor_key.get_secret_value())


# The youngest a row may be and still be pruned, in days. The database holds the retention role
# to the same numbers (migration 0018); a test compares them.
RETENTION_MIN_EVENT_DAYS = 7
RETENTION_MIN_INCIDENT_DAYS = 30
RETENTION_MIN_TOKEN_DAYS = 7
RETENTION_MIN_TOOL_CHANGE_DAYS = 90
RETENTION_MAX_DAYS = 36_500


class RetentionSettings(LoggingSettings):
    """``retention-run``: the retention role's database access and the periods. Nothing else.

    No master key and no ``DATABASE_URL``; ``RETENTION_DATABASE_URL`` is given to no other
    service (a gate check reads the other services' environments). A period that is not set
    keeps that data for ever: nothing is deleted by default.
    """

    retention_database_url: SecretStr = Field(min_length=1)
    """The ``hawkxdr_retention`` role."""
    retention_event_days: int | None = Field(
        default=None, ge=RETENTION_MIN_EVENT_DAYS, le=RETENTION_MAX_DAYS
    )
    """Events, guard decisions, gateway denials, processing records and pending signals."""
    retention_event_key_days: int | None = Field(
        default=None, ge=RETENTION_MIN_EVENT_DAYS, le=RETENTION_MAX_DAYS
    )
    """Idempotency keys. Empty means as long as events; never shorter."""
    retention_incident_days: int | None = Field(
        default=None, ge=RETENTION_MIN_INCIDENT_DAYS, le=RETENTION_MAX_DAYS
    )
    """Resolved incidents, from the day they were resolved."""
    retention_token_days: int | None = Field(
        default=None, ge=RETENTION_MIN_TOKEN_DAYS, le=RETENTION_MAX_DAYS
    )
    """Agent and operator tokens, from the day they expired."""
    retention_tool_change_days: int | None = Field(
        default=None, ge=RETENTION_MIN_TOOL_CHANGE_DAYS, le=RETENTION_MAX_DAYS
    )
    """The MCP tool change log."""
    retention_batch_size: int = Field(default=1000, ge=1, le=10_000)
    """Rows deleted in one transaction."""
    retention_lock_timeout_ms: int = Field(default=1000, ge=10, le=60_000)
    """How long a statement waits for a lock before the batch is given up."""
    retention_statement_timeout_ms: int = Field(default=30_000, ge=100, le=600_000)
    """The longest one statement may run, and so hold its locks."""

    @model_validator(mode="after")
    def _keys_outlive_events(self) -> Self:
        keys, events = self.retention_event_key_days, self.retention_event_days
        if keys is not None and (events is None or keys < events):
            raise ValueError(
                "RETENTION_EVENT_KEY_DAYS needs RETENTION_EVENT_DAYS and must not be shorter"
            )
        return self

    @property
    def periods(self) -> dict[str, int | None]:
        """The period of each category, in days; ``None`` keeps the data for ever."""
        return {
            "events": self.retention_event_days,
            "event_keys": self.retention_event_key_days or self.retention_event_days,
            "incidents": self.retention_incident_days,
            "tokens": self.retention_token_days,
            "tool_changes": self.retention_tool_change_days,
        }


EVIDENCE_WAIT_HARD_MAX_SECONDS = 60.0
"""No setting can make an alert wait longer than this for its evidence."""


class AlertSettings(WorkerSettings, CryptoSettings, AlertSendSettings):
    """Settings for the alerts process. ``DATABASE_URL`` uses the ``hawkxdr_app`` role."""

    alerts_consumer_group: str = Field(default="alerts", min_length=1)
    alerts_max_attempts: int = Field(default=6, ge=1, le=20)
    alerts_retry_base_seconds: float = Field(default=2.0, gt=0)
    alerts_retry_max_seconds: float = Field(default=300.0, gt=0)
    # The longest a receiver's Retry-After is obeyed.
    alerts_retry_after_cap_seconds: float = Field(default=300.0, gt=0)
    # How long to wait for masked evidence before sending without it.
    alerts_evidence_wait_seconds: float = Field(
        default=10.0, ge=0, le=EVIDENCE_WAIT_HARD_MAX_SECONDS
    )
    alerts_evidence_poll_seconds: float = Field(default=2.0, gt=0)
    # Every poll and every attempt is a delivery of the same message, so the shared limit
    # has to be larger than in event workers.
    worker_max_attempts: int = Field(default=60, ge=1)

    @model_validator(mode="after")
    def _limits_fit_together(self) -> Self:
        polls = math.ceil(self.alerts_evidence_wait_seconds / self.alerts_evidence_poll_seconds)
        if self.worker_max_attempts < self.alerts_max_attempts + polls + 5:
            raise ValueError(
                "WORKER_MAX_ATTEMPTS must exceed ALERTS_MAX_ATTEMPTS plus the evidence polls"
            )
        # Sending shares the handler's time with database work and name resolution.
        if self.alerts_total_timeout_seconds + 3 > self.worker_handler_timeout_seconds:
            raise ValueError(
                "ALERTS_TOTAL_TIMEOUT_SECONDS must be 3 or more below the handler timeout"
            )
        return self


class InvestigatorWorkerSettings(WorkerSettings, CryptoSettings, InvestigatorSettings):
    """Settings for the investigator process. ``DATABASE_URL`` uses ``hawkxdr_app``."""

    investigator_consumer_group: str = Field(default="investigator", min_length=1)
    # How long to wait for masked evidence, from the incident's last change, before
    # investigating without it. The wait never uses the dead-letter attempt limit up: it is
    # bounded by this time, and the limit below leaves room for it.
    investigator_evidence_wait_seconds: float = Field(
        default=20.0, ge=0, le=EVIDENCE_WAIT_HARD_MAX_SECONDS
    )
    investigator_evidence_poll_seconds: float = Field(default=2.0, gt=0)
    # Model calls per investigation. A failure after the last one is stored for a person.
    investigator_model_max_attempts: int = Field(default=3, ge=1, le=10)
    investigator_model_retry_base_seconds: float = Field(default=5.0, gt=0)
    investigator_model_retry_max_seconds: float = Field(default=120.0, gt=0)
    # A call takes the model timeout plus database work, so these are longer than a worker's.
    worker_handler_timeout_seconds: float = Field(default=60.0, gt=0)
    worker_claim_idle_seconds: float = Field(default=120.0, gt=0)
    # Evidence polls, model retries and claim polls are deliveries of the same message.
    worker_max_attempts: int = Field(default=60, ge=1)

    @model_validator(mode="after")
    def _limits_fit_together(self) -> Self:
        polls = math.ceil(
            self.investigator_evidence_wait_seconds / self.investigator_evidence_poll_seconds
        )
        if self.worker_max_attempts < polls + self.investigator_model_max_attempts + 20:
            raise ValueError(
                "WORKER_MAX_ATTEMPTS must exceed the evidence polls plus the model attempts by 20"
            )
        if self.investigator_model_timeout_seconds + 10 > self.worker_handler_timeout_seconds:
            raise ValueError(
                "INVESTIGATOR_MODEL_TIMEOUT_SECONDS must be 10 or more below the handler timeout"
            )
        return self


class McpUpstreamSettings(_EnvSettings):
    """How the gateway and the admin CLI reach upstream MCP servers."""

    # Off in production. On, it allows http and loopback or private addresses, for local
    # upstreams. Cloud metadata and link-local addresses stay blocked.
    mcp_allow_insecure_upstreams: bool = False
    mcp_upstream_connect_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    # One whole exchange with an upstream: every request of a call, and the answer.
    mcp_upstream_total_timeout_seconds: float = Field(default=15.0, gt=0, le=120)
    # A longer response is an error, never cut and passed on.
    mcp_upstream_max_response_bytes: int = Field(default=1_048_576, ge=1_024, le=16_777_216)

    @model_validator(mode="after")
    def _connect_fits_in_total(self) -> Self:
        if self.mcp_upstream_connect_timeout_seconds > self.mcp_upstream_total_timeout_seconds:
            raise ValueError("MCP_UPSTREAM_CONNECT_TIMEOUT_SECONDS must not exceed the total")
        return self


class McpGatewaySettings(
    DatabaseSettings,
    CryptoSettings,
    McpUpstreamSettings,
    McpScanSettings,
    AgentTokenSettings,
    GuardSettings,
    AuthThrottleSettings,
):
    """Settings for the MCP gateway process. ``DATABASE_URL`` uses the ``hawkxdr_app`` role."""

    # Counts refused tokens only. A valid token is served whether Redis answers or not.
    redis_url: RedisDsn
    redis_timeout_seconds: float = Field(default=2.0, gt=0)

    mcp_gateway_host: str = "127.0.0.1"
    mcp_gateway_port: int = Field(default=8100, ge=1, le=65535)
    # How long the upstream's descriptions and schemas, as last read, are trusted to match
    # the pins. This is the longest an upstream change can go unseen on the call path.
    mcp_pin_check_ttl_seconds: float = Field(default=30.0, gt=0, le=3600)
    # Larger requests are refused before anything reads them.
    mcp_gateway_max_body_bytes: int = Field(default=1_048_576, ge=1_024)
    # Calls running at once for one token, per gateway process.
    mcp_gateway_max_concurrent_per_token: int = Field(default=8, ge=1, le=1000)
    # A token's last_used_at is written at most this often.
    mcp_gateway_last_used_interval_seconds: float = Field(default=60.0, gt=0)
    # Tool arguments larger, deeper or with more keys than this are denied before any rule
    # or upstream sees them. The size is measured as compact JSON in UTF-8 and must not
    # exceed the guard's content limit, or the guard would only ever see "too large".
    mcp_args_max_bytes: int = Field(default=32_768, ge=1)
    mcp_args_max_depth: int = Field(default=16, ge=1, le=64)
    mcp_args_max_keys: int = Field(default=200, ge=1)

    @model_validator(mode="after")
    def _arguments_fit_the_guard(self) -> Self:
        if self.mcp_args_max_bytes > self.guard_max_content_bytes:
            raise ValueError("MCP_ARGS_MAX_BYTES must not exceed GUARD_MAX_CONTENT_BYTES")
        return self
