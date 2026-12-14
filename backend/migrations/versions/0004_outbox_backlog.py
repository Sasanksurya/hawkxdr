"""Let intake measure the unpublished outbox without seeing any row.

``hawkxdr_app`` sees only its own tenant, and every table forces row-level security
on its owner too. So the owner, which no request-serving process connects as, may
read unpublished rows, and a ``SECURITY DEFINER`` function returns only their
number, capped by the caller.

Revision ID: 0004
Revises: 0003
"""

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | None = None
depends_on: str | None = None

SIGNATURE = "public.unpublished_outbox_count(integer)"


def upgrade() -> None:
    op.execute(
        "CREATE POLICY backlog_count ON public.outbox FOR SELECT TO hawkxdr_owner "
        "USING (published_at IS NULL)"
    )
    op.execute(
        """
        CREATE FUNCTION public.unpublished_outbox_count(up_to integer) RETURNS bigint
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT count(*) FROM (
                SELECT 1 FROM public.outbox WHERE published_at IS NULL LIMIT greatest(up_to, 0)
            ) AS waiting
        $$
        """
    )
    op.execute(f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO hawkxdr_app")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION {SIGNATURE}")
    op.execute("DROP POLICY backlog_count ON public.outbox")
