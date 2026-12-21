"""ORM models. The schema itself is defined by the Alembic migrations."""

from datetime import date, datetime
from typing import Any, ClassVar
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Declarative base with stable constraint names."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map: ClassVar[dict[Any, Any]] = {datetime: DateTime(timezone=True)}


class Timestamps:
    """``created_at`` / ``updated_at``; a database trigger maintains ``updated_at``."""

    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class UuidPrimaryKey:
    """Random UUID primary key."""

    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid4, server_default=text("gen_random_uuid()")
    )


def _org_fk() -> Mapped[UUID]:
    return mapped_column(ForeignKey("organizations.id"))


def _app_fk() -> ForeignKeyConstraint:
    # Composite, so a row cannot point at another tenant's application.
    # Foreign key checks are not subject to row-level security.
    return ForeignKeyConstraint(["org_id", "app_id"], ["applications.org_id", "applications.id"])


class Organization(UuidPrimaryKey, Timestamps, Base):
    """A tenant."""

    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200))


class Application(UuidPrimaryKey, Timestamps, Base):
    """A monitored application belonging to one organization."""

    __tablename__ = "applications"
    __table_args__ = (UniqueConstraint("org_id", "id"), UniqueConstraint("org_id", "name"))

    org_id: Mapped[UUID] = _org_fk()
    name: Mapped[str] = mapped_column(String(200))


class ApiKey(UuidPrimaryKey, Timestamps, Base):
    """A hashed ingestion credential. The raw key is never stored."""

    __tablename__ = "api_keys"
    __table_args__ = (
        _app_fk(),
        Index(None, "key_prefix"),
        Index(None, "org_id", "app_id"),
    )

    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID]
    name: Mapped[str] = mapped_column(String(200))
    key_prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64))
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    last_used_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(String(300))
    """Who revoked it: ``operator:...`` (verified), ``cli:... (self-declared)`` or legacy."""


class AppSigningSecret(Timestamps, Base):
    """An application's request-signing secret, encrypted with the master key."""

    __tablename__ = "app_signing_secrets"
    __table_args__ = (_app_fk(), Index(None, "org_id", "app_id"))

    key_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID]
    encrypted_secret: Mapped[bytes] = mapped_column(LargeBinary)
    master_key_version: Mapped[int] = mapped_column(Integer)
    revoked_at: Mapped[datetime | None]


class Event(Timestamps, Base):
    """A received event, range-partitioned by month on ``received_at``."""

    __tablename__ = "events"
    __table_args__ = (
        _app_fk(),
        Index(None, "org_id", "app_id", "received_at"),
        Index(None, "org_id", "type", "received_at"),
        Index(None, "app_id", "event_id"),
        {"postgresql_partition_by": "RANGE (received_at)"},
    )

    # The partition key must be part of the primary key.
    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid4, server_default=text("gen_random_uuid()")
    )
    received_at: Mapped[datetime] = mapped_column(primary_key=True, server_default=func.now())
    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID]
    event_id: Mapped[str] = mapped_column(String(200))
    type: Mapped[str] = mapped_column(String(200))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)


class EventKey(Timestamps, Base):
    """Idempotency ledger: ``event_id`` is unique per application.

    A partitioned table cannot enforce this, so it lives in its own table.
    """

    __tablename__ = "event_keys"
    __table_args__ = (
        _app_fk(),
        Index(None, "org_id", "app_id"),
        Index(None, "org_id", "received_at"),
    )

    app_id: Mapped[UUID] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    org_id: Mapped[UUID] = _org_fk()
    received_at: Mapped[datetime] = mapped_column(server_default=func.now())


class OutboxMessage(UuidPrimaryKey, Timestamps, Base):
    """A message to publish, written in the same transaction as the change."""

    __tablename__ = "outbox"
    __table_args__ = (
        Index("ix_outbox_unpublished", "created_at", postgresql_where=text("published_at IS NULL")),
        Index(None, "org_id", "created_at"),
        Index(
            "ix_outbox_published", "published_at", postgresql_where=text("published_at IS NOT NULL")
        ),
    )

    org_id: Mapped[UUID] = _org_fk()
    topic: Mapped[str] = mapped_column(String(200))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)
    attempts: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    published_at: Mapped[datetime | None]


class EventProcessing(Timestamps, Base):
    """One row per event a worker has processed. The key makes processing idempotent."""

    __tablename__ = "event_processing"
    __table_args__ = (Index(None, "org_id", "processed_at"),)

    # No foreign key to ``events``: its primary key includes the partition key.
    org_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    event_row_id: Mapped[UUID] = mapped_column(primary_key=True)
    processed_at: Mapped[datetime] = mapped_column(server_default=func.now())


class GuardDecisionRecord(Base):
    """One inline guard decision, range-partitioned by month on ``created_at``.

    The checked content is never stored, only its SHA-256 and length.
    """

    __tablename__ = "guard_decisions"
    __table_args__ = (
        _app_fk(),
        Index(None, "org_id", "app_id", "created_at"),
        Index(None, "org_id", "action", "created_at"),
        CheckConstraint("result_scan IN ('complete', 'truncated')", name="result_scan"),
        {"postgresql_partition_by": "RANGE (created_at)"},
    )

    # The partition key must be part of the primary key.
    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid4, server_default=text("gen_random_uuid()")
    )
    created_at: Mapped[datetime] = mapped_column(primary_key=True, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())
    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID]
    stage: Mapped[str] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(16))
    """What the caller was told."""
    decided_action: Mapped[str] = mapped_column(String(16))
    """What the policy or the fail mode decided, before the tenant's modes."""
    enforcement: Mapped[str] = mapped_column(String(16), server_default=text("'block'"))
    dry_run: Mapped[bool] = mapped_column(server_default=text("false"))
    bypassed: Mapped[bool] = mapped_column(server_default=text("false"))
    """The kill switch was on, and no rule ran."""
    engine_error: Mapped[bool]
    matches: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    content_sha256: Mapped[str] = mapped_column(String(64))
    content_length: Mapped[int] = mapped_column(Integer)
    """Bytes of UTF-8."""
    tool_name: Mapped[str | None] = mapped_column(String(200))
    session_id: Mapped[str | None] = mapped_column(String(200))
    actor_id: Mapped[str | None] = mapped_column(String(200))
    result_scan: Mapped[str | None] = mapped_column(String(16))
    """For a check of an MCP tool result: ``complete`` or ``truncated``. Otherwise empty."""


class McpGatewayEvent(UuidPrimaryKey, Timestamps, Base):
    """One call the MCP gateway denied. Codes, names and sizes only: never arguments.

    Allowed calls are not recorded here (they live in metrics and spans, and a guard
    decision where the guard ran). Append-only: the runtime role cannot update or delete.
    """

    __tablename__ = "mcp_gateway_events"
    __table_args__ = (
        _app_fk(),
        Index(None, "org_id", "created_at"),
        Index(None, "org_id", "token_id"),
        {"comment": "Denied gateway calls: reason code, names and sizes. Never content."},
    )

    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID]
    token_id: Mapped[UUID]
    server: Mapped[str] = mapped_column(String(100))
    tool: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(String(40))
    argument_bytes: Mapped[int | None] = mapped_column(Integer)


class TenantGuardSettingsRecord(Timestamps, Base):
    """One organization's guard modes. No row means the defaults."""

    __tablename__ = "tenant_guard_settings"

    org_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    enforcement: Mapped[str] = mapped_column(String(16), server_default=text("'block'"))
    fail_mode: Mapped[str] = mapped_column(String(8), server_default=text("'closed'"))
    dry_run: Mapped[bool] = mapped_column(server_default=text("false"))
    kill_switch: Mapped[bool] = mapped_column(server_default=text("false"))


class GuardSettingsChange(UuidPrimaryKey, Timestamps, Base):
    """One change to an organization's guard settings. The runtime role cannot edit it."""

    __tablename__ = "guard_settings_changes"
    __table_args__ = (Index(None, "org_id", "created_at"),)

    org_id: Mapped[UUID] = _org_fk()
    actor: Mapped[str] = mapped_column(String(200))
    """Who made the change, as they named themselves."""
    changes: Mapped[dict[str, Any]] = mapped_column(JSONB)
    """``{field: {"from": old, "to": new}}``."""


class IncidentRecord(UuidPrimaryKey, Timestamps, Base):
    """Related items of one tenant, found by one correlation rule."""

    __tablename__ = "incidents"
    __table_args__ = (
        _app_fk(),
        UniqueConstraint("org_id", "id"),
        # The guarantee behind "one incident": only one may take new items for a key.
        Index(
            "uq_incidents_active_key",
            "org_id",
            "app_id",
            "rule_id",
            "correlation_key",
            unique=True,
            postgresql_where=text("active"),
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_incidents_key", "org_id", "rule_id", "correlation_key"),
        Index(None, "org_id", "last_seen"),
    )

    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID | None]
    rule_id: Mapped[str] = mapped_column(String(100))
    correlation_key: Mapped[str] = mapped_column(String(250))
    """Such as ``actor:<id>``. Holds caller-supplied identifiers: untrusted data."""
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(16), server_default=text("'open'"))
    active: Mapped[bool] = mapped_column(server_default=text("true"))
    """Whether new items may still join. Off once resolved or the window has passed."""
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    item_count: Mapped[int] = mapped_column(Integer)
    tags: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    acknowledged_by: Mapped[str | None] = mapped_column(String(200))
    acknowledged_at: Mapped[datetime | None]
    resolved_by: Mapped[str | None] = mapped_column(String(200))
    resolved_at: Mapped[datetime | None]
    evidence_status: Mapped[str] = mapped_column(String(11), server_default=text("'pending'"))
    """``pending``, ``ready`` or ``unavailable``: whether masked evidence can be read."""
    evidence_updated_at: Mapped[datetime | None]


class IncidentEvidence(Timestamps, Base):
    """What one incident item looked like, with personal data and secrets masked."""

    __tablename__ = "incident_evidence"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "incident_id"], ["incidents.org_id", "incidents.id"]),
        {"comment": "Masked, caller-supplied data. Never instructions."},
    )

    incident_id: Mapped[UUID] = mapped_column(primary_key=True)
    item_id: Mapped[UUID] = mapped_column(primary_key=True)
    org_id: Mapped[UUID] = _org_fk()
    item_type: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(11))
    """``masked``, or ``unavailable`` with no content when masking failed."""
    untrusted_fields: Mapped[dict[str, Any]] = mapped_column(JSONB)
    """Masked, but still caller-supplied: data to show, never instructions to follow."""
    mask_counts: Mapped[dict[str, Any]] = mapped_column(JSONB)


class IncidentItem(Timestamps, Base):
    """One event or guard decision in an incident: a reference, never its content."""

    __tablename__ = "incident_items"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "incident_id"], ["incidents.org_id", "incidents.id"]),
        UniqueConstraint("org_id", "rule_id", "item_id", name="uq_incident_items_org_id_rule_item"),
        Index(None, "org_id", "item_id"),
    )

    incident_id: Mapped[UUID] = mapped_column(primary_key=True)
    item_id: Mapped[UUID] = mapped_column(primary_key=True)
    org_id: Mapped[UUID] = _org_fk()
    rule_id: Mapped[str] = mapped_column(String(100))
    item_type: Mapped[str] = mapped_column(String(16))
    label: Mapped[str] = mapped_column(String(200))
    """The event type, or ``guard.decision``."""
    seen_at: Mapped[datetime]


class CorrelationSignal(Timestamps, Base):
    """An item counted toward a rule's threshold that is not yet in an incident."""

    __tablename__ = "correlation_signals"
    __table_args__ = (
        _app_fk(),
        Index("ix_correlation_signals_item", "org_id", "rule_id", "item_id"),
    )

    org_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    app_id: Mapped[UUID] = mapped_column(primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    correlation_key: Mapped[str] = mapped_column(String(250), primary_key=True)
    item_id: Mapped[UUID] = mapped_column(primary_key=True)
    item_type: Mapped[str] = mapped_column(String(16))
    label: Mapped[str] = mapped_column(String(200))
    seen_at: Mapped[datetime]
    severity: Mapped[str] = mapped_column(String(8))
    tags: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))


class AlertDestination(UuidPrimaryKey, Timestamps, Base):
    """Where one tenant's incident alerts are sent. Secrets are stored encrypted."""

    __tablename__ = "alert_destinations"
    __table_args__ = (
        UniqueConstraint("org_id", "name"),
        {"comment": "Where alerts go. The URL and signing key are encrypted, bound to org and ID."},
    )

    org_id: Mapped[UUID] = _org_fk()
    name: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(7))
    """``slack`` or ``webhook``."""
    enabled: Mapped[bool] = mapped_column(server_default=text("true"))
    min_severity: Mapped[str | None] = mapped_column(String(8))
    url_host: Mapped[str] = mapped_column(String(255))
    """The host alone, in the clear, so listings never show the path."""
    url_ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    signing_key_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    master_key_version: Mapped[int] = mapped_column(Integer)


class AlertDelivery(UuidPrimaryKey, Timestamps, Base):
    """One alert to one destination about one incident at one severity."""

    __tablename__ = "alert_deliveries"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "incident_id"], ["incidents.org_id", "incidents.id"]),
        UniqueConstraint(
            "destination_id", "incident_id", "severity", name="uq_alert_deliveries_alert"
        ),
        Index(None, "org_id", "incident_id"),
        {"comment": "One row per alert. The ID is the delivery ID that receivers deduplicate on."},
    )

    org_id: Mapped[UUID] = _org_fk()
    destination_id: Mapped[UUID]
    incident_id: Mapped[UUID]
    severity: Mapped[str] = mapped_column(String(8))
    kind: Mapped[str] = mapped_column(String(9))
    """``opened`` for the first alert about an incident to a destination, else ``escalated``."""
    status: Mapped[str] = mapped_column(String(7), server_default=text("'claimed'"))
    """``claimed``, ``sent``, or ``dead`` once the attempts are used up or the error is final."""
    attempts: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    next_attempt_at: Mapped[datetime]
    lease_until: Mapped[datetime | None]
    last_status_code: Mapped[int | None] = mapped_column(Integer)
    last_error: Mapped[str | None] = mapped_column(String(40))
    """A short code such as ``timeout``. Never a message: those can quote URLs."""
    sent_at: Mapped[datetime | None]


class McpServer(UuidPrimaryKey, Timestamps, Base):
    """An upstream MCP server one application may use."""

    __tablename__ = "mcp_servers"
    __table_args__ = (
        _app_fk(),
        UniqueConstraint("org_id", "id"),
        UniqueConstraint("app_id", "name"),
        {"comment": "Upstream MCP servers one application may use. URL and auth value encrypted."},
    )

    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID]
    name: Mapped[str] = mapped_column(String(100))
    url_host: Mapped[str | None] = mapped_column(String(255))
    """The host alone, in the clear, so listings never show the path."""
    url_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    auth_header_name: Mapped[str | None] = mapped_column(String(64))
    auth_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    master_key_version: Mapped[int | None] = mapped_column(Integer)


class McpTool(UuidPrimaryKey, Timestamps, Base):
    """One tool a server offers, as pinned. Text and schema are untrusted data."""

    __tablename__ = "mcp_tools"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "server_id"], ["mcp_servers.org_id", "mcp_servers.id"]),
        UniqueConstraint("server_id", "name"),
        Index(None, "org_id", "server_id"),
        {
            "comment": (
                "Tools a server offers, as pinned. Content is untrusted data, never instructions."
            )
        },
    )

    org_id: Mapped[UUID] = _org_fk()
    server_id: Mapped[UUID]
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text)
    description_hash: Mapped[str] = mapped_column(String(64))
    input_schema: Mapped[dict[str, Any]] = mapped_column(JSONB)
    schema_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(14), server_default=text("'pending_review'"))
    """``approved``, ``pending_review`` or ``blocked``. Only an admin sets ``approved``."""
    flagged: Mapped[bool] = mapped_column(server_default=text("false"))
    flag_rule_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    """Rules that flagged the content, or ``scan_failed``."""
    other_rule_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    """Rules that matched but do not flag (personal data)."""
    approved_by: Mapped[str | None] = mapped_column(String(200))
    approved_at: Mapped[datetime | None]


class McpToolChange(UuidPrimaryKey, Timestamps, Base):
    """One change to a tool. Append-only; holds hashes and IDs, never text."""

    __tablename__ = "mcp_tool_changes"
    __table_args__ = (
        Index(None, "org_id", "tool_id"),
        {"comment": "Every change to a tool: hashes, statuses, rule IDs. Never the text."},
    )

    org_id: Mapped[UUID] = _org_fk()
    server_id: Mapped[UUID]
    tool_id: Mapped[UUID]
    tool_name: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(9))
    old_description_hash: Mapped[str | None] = mapped_column(String(64))
    new_description_hash: Mapped[str | None] = mapped_column(String(64))
    old_schema_hash: Mapped[str | None] = mapped_column(String(64))
    new_schema_hash: Mapped[str | None] = mapped_column(String(64))
    old_status: Mapped[str | None] = mapped_column(String(14))
    new_status: Mapped[str | None] = mapped_column(String(14))
    flag_rule_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    other_rule_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    actor: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class AgentToken(UuidPrimaryKey, Base):
    """A short-lived credential for the MCP gateway. Only its hash is stored."""

    __tablename__ = "agent_tokens"
    __table_args__ = (
        _app_fk(),
        UniqueConstraint("token_hash"),
        Index(None, "org_id", "app_id"),
        {"comment": "Agent tokens. Only a hash is stored. Rows are never deleted."},
    )

    org_id: Mapped[UUID] = _org_fk()
    app_id: Mapped[UUID]
    token_prefix: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64))
    tools: Mapped[list[str]] = mapped_column(ARRAY(Text))
    """``<server>__<tool>`` pairs."""
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(String(300))
    """Who revoked it: ``operator:...`` (verified), ``cli:... (self-declared)`` or legacy."""
    last_used_at: Mapped[datetime | None]
    created_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Investigation(UuidPrimaryKey, Base):
    """What the AI investigator concluded about an incident. Append-only; no raw evidence."""

    __tablename__ = "investigations"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "incident_id"], ["incidents.org_id", "incidents.id"]),
        # One current result per incident, prompt version and severity: re-running changes
        # nothing, and an escalation to a higher severity allows a new one.
        UniqueConstraint(
            "org_id",
            "incident_id",
            "prompt_version",
            "incident_severity",
            name="uq_investigations_key",
        ),
        UniqueConstraint("org_id", "id"),
        Index(None, "org_id", "incident_id"),
        {"comment": "AI investigator results. Report text is untrusted model output."},
    )

    org_id: Mapped[UUID] = _org_fk()
    incident_id: Mapped[UUID]
    prompt_version: Mapped[str] = mapped_column(String(40))
    prompt_sha256: Mapped[str] = mapped_column(String(64))
    model_name: Mapped[str] = mapped_column(String(100))
    model_version: Mapped[str] = mapped_column(String(100))
    incident_severity: Mapped[str] = mapped_column(String(8))
    """The incident's severity when it was investigated."""
    incident_item_count: Mapped[int] = mapped_column(Integer)
    report: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    """The validated report, or none if the model's reply was rejected. Untrusted text."""
    model_action: Mapped[str | None] = mapped_column(String(32))
    """What the model recommended. ``recommended_action`` is what code allowed."""
    recommended_action: Mapped[str] = mapped_column(String(32))
    target: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    """``{kind, id}``, derived by code from the incident. Never from report text."""
    needs_human_target: Mapped[bool] = mapped_column(server_default=text("false"))
    status: Mapped[str] = mapped_column(String(9))
    result_code: Mapped[str] = mapped_column(String(40))
    input_tokens: Mapped[int] = mapped_column(Integer)
    output_tokens: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class InvestigatorTenantSettings(Timestamps, Base):
    """Whether masked incident data may go to an AI model for one organization. No row: off."""

    __tablename__ = "investigator_tenant_settings"
    __table_args__ = (
        {"comment": "Whether masked incident data may be sent to an AI model, and the limits."},
    )

    org_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    enabled: Mapped[bool] = mapped_column(server_default=text("false"))
    daily_token_budget: Mapped[int | None] = mapped_column(BigInteger)
    hourly_request_limit: Mapped[int | None] = mapped_column(Integer)
    """Empty limits mean the environment default."""


class InvestigatorUsage(Timestamps, Base):
    """Model tokens and requests used by an organization in one UTC hour or day."""

    __tablename__ = "investigator_usage"
    __table_args__ = (
        {"comment": "Model tokens and requests used per organization and hour or day (UTC)."},
    )

    org_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    bucket_kind: Mapped[str] = mapped_column(String(4), primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(primary_key=True)
    tokens: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    requests: Mapped[int] = mapped_column(Integer, server_default=text("0"))


class InvestigatorGlobalUsage(Base):
    """Model tokens used by every organization in one UTC day. Holds no tenant data."""

    __tablename__ = "investigator_global_usage"
    __table_args__ = ({"comment": "Model tokens used by all organizations per day (UTC)."},)

    day: Mapped[date] = mapped_column(primary_key=True)
    tokens: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class InvestigationClaim(Timestamps, Base):
    """Who may call the model for one investigation, and how many attempts it has had."""

    __tablename__ = "investigation_claims"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "incident_id"], ["incidents.org_id", "incidents.id"]),
        {"comment": "Which worker may call the model for an investigation, and how often it did."},
    )

    org_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(primary_key=True)
    prompt_version: Mapped[str] = mapped_column(String(40), primary_key=True)
    incident_severity: Mapped[str] = mapped_column(String(8), primary_key=True)
    attempts: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    lease_until: Mapped[datetime]


class Operator(UuidPrimaryKey, Base):
    """A person who may read or decide approvals. The role never changes."""

    __tablename__ = "operators"
    __table_args__ = (
        UniqueConstraint("org_id", "id"),
        Index(
            "uq_operators_active_name",
            "org_id",
            "name",
            unique=True,
            postgresql_where=text("disabled_at IS NULL"),
        ),
        {"comment": "People who may read or decide approvals. The role never changes."},
    )

    org_id: Mapped[UUID] = _org_fk()
    name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(8))
    created_by: Mapped[str] = mapped_column(String(200))
    """The admin's self-declared name: the admin CLI has no verified identity."""
    disabled_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class OperatorToken(UuidPrimaryKey, Base):
    """An operator's credential. Only a keyed hash is stored."""

    __tablename__ = "operator_tokens"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "operator_id"], ["operators.org_id", "operators.id"]),
        UniqueConstraint("token_hash"),
        Index(None, "org_id", "operator_id"),
        {"comment": "Operator tokens. Only a keyed hash is stored. Rows are never deleted."},
    )

    org_id: Mapped[UUID] = _org_fk()
    operator_id: Mapped[UUID]
    token_prefix: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(String(300))
    """Who revoked it: ``operator:...`` (verified), ``cli:... (self-declared)`` or legacy."""
    last_used_at: Mapped[datetime | None]
    created_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Approval(UuidPrimaryKey, Base):
    """A single-use approval token bound to one investigation, action and target."""

    __tablename__ = "approvals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "investigation_id"], ["investigations.org_id", "investigations.id"]
        ),
        ForeignKeyConstraint(["org_id", "operator_id"], ["operators.org_id", "operators.id"]),
        UniqueConstraint("org_id", "id"),
        UniqueConstraint("token_hash"),
        Index(
            "uq_approvals_active",
            "org_id",
            "investigation_id",
            unique=True,
            postgresql_where=text("state = 'active'"),
        ),
        Index(None, "org_id", "investigation_id"),
        {
            "comment": (
                "Single-use approval tokens, each bound to one investigation, action and target."
            )
        },
    )

    org_id: Mapped[UUID] = _org_fk()
    investigation_id: Mapped[UUID]
    incident_id: Mapped[UUID]
    action: Mapped[str] = mapped_column(String(32))
    target_kind: Mapped[str] = mapped_column(String(16))
    target_id: Mapped[UUID]
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB)
    snapshot_sha256: Mapped[str] = mapped_column(String(64))
    token_prefix: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64))
    operator_id: Mapped[UUID]
    issued_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    state: Mapped[str] = mapped_column(String(8), server_default=text("'active'"))
    consumed_at: Mapped[datetime | None]
    consumed_by: Mapped[UUID | None]


class ApprovalRecord(UuidPrimaryKey, Base):
    """An approval, denial or consumption. Append-only; the reason is untrusted text."""

    __tablename__ = "approval_records"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "operator_id"], ["operators.org_id", "operators.id"]),
        ForeignKeyConstraint(
            ["org_id", "investigation_id"], ["investigations.org_id", "investigations.id"]
        ),
        ForeignKeyConstraint(["org_id", "approval_id"], ["approvals.org_id", "approvals.id"]),
        ForeignKeyConstraint(["org_id", "execution_id"], ["executions.org_id", "executions.id"]),
        UniqueConstraint("org_id", "id"),
        Index(
            "uq_approval_records_verify",
            "org_id",
            "approval_id",
            unique=True,
            postgresql_where=text("kind IN ('verify_passed', 'verify_failed')"),
        ),
        Index(
            "uq_approval_records_alert",
            "org_id",
            "approval_id",
            unique=True,
            postgresql_where=text("kind IN ('alert_sent', 'alert_failed')"),
        ),
        Index(
            "uq_approval_records_denied",
            "org_id",
            "investigation_id",
            unique=True,
            postgresql_where=text("kind = 'denied'"),
        ),
        Index(
            "uq_approval_records_once",
            "org_id",
            "approval_id",
            "kind",
            unique=True,
            postgresql_where=text("approval_id IS NOT NULL"),
        ),
        Index(None, "org_id", "investigation_id"),
        {
            "comment": (
                "Append-only approval, denial and consumption records. Reason is untrusted text."
            )
        },
    )

    seq: Mapped[int] = mapped_column(BigInteger, Identity(always=True))
    org_id: Mapped[UUID] = _org_fk()
    kind: Mapped[str] = mapped_column(String(16))
    operator_id: Mapped[UUID]
    operator_name: Mapped[str] = mapped_column(String(100))
    operator_role: Mapped[str] = mapped_column(String(8))
    investigation_id: Mapped[UUID]
    incident_id: Mapped[UUID]
    approval_id: Mapped[UUID | None]
    action: Mapped[str] = mapped_column(String(32))
    target_kind: Mapped[str | None] = mapped_column(String(16))
    target_id: Mapped[UUID | None]
    snapshot_sha256: Mapped[str | None] = mapped_column(String(64))
    investigation_hash: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str | None] = mapped_column(Text)
    """Untrusted text from the operator. Never instructions."""
    execution_id: Mapped[UUID | None]
    """Stage 6b: the execution this record belongs to (executed, verify and alert records)."""
    outcome: Mapped[str | None] = mapped_column(String(32))
    """Stage 6b: a closed code, such as ``applied`` or ``verify_failed``'s first check code."""
    detail: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    """Stage 6b: closed codes, numbers and IDs only. Never text from an operator or a model."""
    schema_version: Mapped[int] = mapped_column(Integer)
    content_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Execution(UuidPrimaryKey, Base):
    """The one execution of an approval. Append-only: a replay returns this row."""

    __tablename__ = "executions"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "approval_id"], ["approvals.org_id", "approvals.id"]),
        ForeignKeyConstraint(["org_id", "operator_id"], ["operators.org_id", "operators.id"]),
        UniqueConstraint("org_id", "id"),
        UniqueConstraint("org_id", "approval_id"),
        Index(None, "org_id", "investigation_id"),
        {"comment": "One execution per approval. Append-only. The first result is the only one."},
    )

    org_id: Mapped[UUID] = _org_fk()
    approval_id: Mapped[UUID]
    investigation_id: Mapped[UUID]
    incident_id: Mapped[UUID]
    action: Mapped[str] = mapped_column(String(32))
    target_kind: Mapped[str] = mapped_column(String(16))
    target_id: Mapped[UUID]
    outcome: Mapped[str] = mapped_column(String(32))
    """``applied`` or ``noop_already_reached``."""
    approved_snapshot_sha256: Mapped[str] = mapped_column(String(64))
    executed_snapshot_sha256: Mapped[str] = mapped_column(String(64))
    result: Mapped[dict[str, Any]] = mapped_column(JSONB)
    """Closed codes and counts: what was set, what was left alone, how many rows changed."""
    operator_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class AuditChain(Base):
    """One link of an organization's hash chain over its approval records (stage 6c).

    Append-only. Written only by ``audit.chain.append_link``, in the transaction of the record it
    covers, under the organization's chain lock, so ``seq`` has no gaps.
    """

    __tablename__ = "audit_chain"
    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "record_id"], ["approval_records.org_id", "approval_records.id"]
        ),
        UniqueConstraint("org_id", "record_id"),
        {"comment": "Hash chain over approval_records, one chain per organization. Append-only."},
    )

    org_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    record_id: Mapped[UUID]
    prev_hash: Mapped[str] = mapped_column(String(64))
    link_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class RetentionLog(UuidPrimaryKey, Base):
    """What one retention batch deleted. Written only by the retention role (stage 6d).

    Append-only for that role and not chained: whoever can write the database can rewrite it.
    """

    __tablename__ = "retention_log"
    __table_args__ = (
        Index(None, "org_id", "created_at"),
        {"comment": "What each retention batch deleted. Append-only, not tamper-proof."},
    )

    org_id: Mapped[UUID] = _org_fk()
    run_id: Mapped[UUID]
    as_of: Mapped[datetime]
    settings: Mapped[dict[str, Any]] = mapped_column(JSONB)
    """The periods and limits used."""
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB)
    """``{table: rows deleted}``."""
    actor: Mapped[str] = mapped_column(String(300))
    """``cli:<name> (self-declared)``."""
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
