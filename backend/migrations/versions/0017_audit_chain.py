"""Hash chain over approval records, read-only audit role access, and who revoked (stage 6c).

Revision ID: 0017
Revises: 0016

Existing approval records are chained once, per organization, in ascending order of their
``seq`` (the insertion order of ``approval_records``). The table is locked for the whole
migration, so no writer can add a record between the read and the end.
"""

import hashlib
from collections.abc import Iterator
from uuid import UUID

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
AUDIT_ROLE = "hawkxdr_audit"
HEX64 = "'^[0-9a-f]{64}$'"
MATCH = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
BATCH = 1000
LEGACY = "unknown (before stage 6c)"
# The two forms a new revocation may carry. Also in hawkxdr.core.actors; a test compares them.
OPERATOR_PATTERN = (
    r"^operator:[^\n\r]{1,100} \([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\)$"
)
CLI_PATTERN = r"^cli:[^\n\r]{1,200} \(self-declared\)$"
REVOKED_TABLES = ("agent_tokens", "api_keys", "operator_tokens")
# Tables the audit role may read, whatever the organization (its policy is ``USING (true)``).
AUDIT_READS = ("audit_chain", "approval_records", "approvals", "executions")


def _frame(*parts: bytes) -> bytes:
    return b"".join(len(part).to_bytes(4, "big") + part for part in parts)


def _genesis(org_id: UUID) -> str:
    """Return ``hawkxdr.audit.hashing.genesis_hash`` (copied: a migration must not drift)."""
    return hashlib.sha256(_frame(b"hawkxdr.audit.genesis", str(org_id).encode())).hexdigest()


def _link(org_id: UUID, seq: int, prev_hash: str, record_id: UUID, content_hash: str) -> str:
    """Return ``hawkxdr.audit.hashing.link_hash`` (copied for the same reason)."""
    data = _frame(
        b"hawkxdr.audit.v1",
        str(org_id).encode(),
        str(seq).encode(),
        prev_hash.encode(),
        str(record_id).encode(),
        content_hash.encode(),
    )
    return hashlib.sha256(data).hexdigest()


def _links(rows: Iterator[tuple[UUID, UUID, str]]) -> Iterator[dict[str, object]]:
    """Yield one link per ``(org_id, record_id, content_hash)``, rows ordered by organization."""
    current: UUID | None = None
    seq, prev = 0, ""
    for org_id, record_id, content_hash in rows:
        if org_id != current:
            current, seq, prev = org_id, 0, _genesis(org_id)
        seq += 1
        link = _link(org_id, seq, prev, record_id, content_hash)
        yield {"o": org_id, "s": seq, "r": record_id, "p": prev, "l": link}
        prev = link


def _backfill_chain() -> None:
    connection = op.get_bind()
    # Not FORCEd for the length of this transaction: the owner must read every organization.
    connection.execute(sa.text("LOCK TABLE public.approval_records IN ACCESS EXCLUSIVE MODE"))
    connection.execute(sa.text("ALTER TABLE public.approval_records NO FORCE ROW LEVEL SECURITY"))
    rows = connection.execute(
        sa.text("SELECT org_id, id, content_hash FROM public.approval_records ORDER BY org_id, seq")
    )
    insert = sa.text(
        "INSERT INTO public.audit_chain (org_id, seq, record_id, prev_hash, link_hash) "
        "VALUES (:o, :s, :r, :p, :l)"
    )
    batch: list[dict[str, object]] = []
    for link in _links((row[0], row[1], row[2]) for row in rows.fetchall()):
        batch.append(link)
        if len(batch) >= BATCH:
            connection.execute(insert, batch)
            batch = []
    if batch:
        connection.execute(insert, batch)
    connection.execute(sa.text("ALTER TABLE public.approval_records FORCE ROW LEVEL SECURITY"))


def _backfill_revokers() -> None:
    connection = op.get_bind()
    for table in REVOKED_TABLES:
        connection.execute(sa.text(f"ALTER TABLE public.{table} NO FORCE ROW LEVEL SECURITY"))
        connection.execute(
            sa.text(
                f"UPDATE public.{table} SET revoked_by = :legacy "  # noqa: S608 - constants
                "WHERE revoked_at IS NOT NULL AND revoked_by IS NULL"
            ),
            {"legacy": LEGACY},
        )
        connection.execute(sa.text(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY"))


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_approval_records_org_id_id", "approval_records", ["org_id", "id"]
    )
    op.create_table(
        "audit_chain",
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("seq", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("record_id", postgresql.UUID(), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("link_hash", sa.String(64), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("org_id", "seq", name="pk_audit_chain"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name="fk_audit_chain_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "record_id"],
            ["approval_records.org_id", "approval_records.id"],
            name="fk_audit_chain_org_id_record_id",
        ),
        sa.UniqueConstraint("org_id", "record_id", name="uq_audit_chain_org_id_record_id"),
        sa.CheckConstraint("seq >= 1", name="ck_audit_chain_seq"),
        sa.CheckConstraint(
            f"prev_hash ~ {HEX64} AND link_hash ~ {HEX64}", name="ck_audit_chain_hashes"
        ),
        comment="Hash chain over approval_records, one chain per organization. Append-only.",
    )
    _backfill_chain()
    op.execute("ALTER TABLE public.audit_chain ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.audit_chain FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.audit_chain USING ({MATCH}) WITH CHECK ({MATCH})"
    )
    op.execute(f"GRANT SELECT, INSERT ON public.audit_chain TO {APP_ROLE}")

    # A record without a link cannot commit: code that skips the chain fails, not silently.
    op.execute(
        """
        CREATE FUNCTION public.require_audit_link() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.audit_chain
                WHERE org_id = NEW.org_id AND record_id = NEW.id
            ) THEN
                RAISE EXCEPTION 'approval record % has no audit chain link', NEW.id
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NULL;
        END
        $$
        """
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER require_audit_link AFTER INSERT ON public.approval_records "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.require_audit_link()"
    )

    # The audit role reads every organization, on these tables only, and writes nothing.
    op.execute(f"GRANT USAGE ON SCHEMA public TO {AUDIT_ROLE}")
    for table in AUDIT_READS:
        op.execute(f"GRANT SELECT ON public.{table} TO {AUDIT_ROLE}")
        op.execute(
            f"CREATE POLICY audit_read ON public.{table} FOR SELECT TO {AUDIT_ROLE} USING (true)"
        )

    for table in REVOKED_TABLES:
        op.add_column(table, sa.Column("revoked_by", sa.String(300), nullable=True))
    _backfill_revokers()
    for table in REVOKED_TABLES:
        op.execute(
            f"ALTER TABLE public.{table} ADD CONSTRAINT ck_{table}_revoked_by CHECK ("
            "(revoked_at IS NULL AND revoked_by IS NULL) OR (revoked_at IS NOT NULL "
            "AND revoked_by IS NOT NULL AND ("
            f"revoked_by ~ '{OPERATOR_PATTERN}' OR revoked_by ~ '{CLI_PATTERN}' "
            f"OR revoked_by = '{LEGACY}')))"
        )
    # api_keys already lets the runtime role update any column.
    op.execute(f"GRANT UPDATE (revoked_by) ON public.agent_tokens TO {APP_ROLE}")
    op.execute(f"GRANT UPDATE (revoked_by) ON public.operator_tokens TO {APP_ROLE}")


def downgrade() -> None:
    for table in REVOKED_TABLES:
        op.execute(f"ALTER TABLE public.{table} DROP CONSTRAINT ck_{table}_revoked_by")
        op.drop_column(table, "revoked_by")
    for table in AUDIT_READS[1:]:
        op.execute(f"DROP POLICY audit_read ON public.{table}")
    op.execute("DROP TRIGGER require_audit_link ON public.approval_records")
    op.execute("DROP FUNCTION public.require_audit_link()")
    op.drop_table("audit_chain")
    for table in AUDIT_READS[1:]:
        op.execute(f"REVOKE SELECT ON public.{table} FROM {AUDIT_ROLE}")  # noqa: S608 - constants
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {AUDIT_ROLE}")
    op.drop_constraint("uq_approval_records_org_id_id", "approval_records", type_="unique")
