"""Remove the organizations a run made, and nothing else.

There is no product command that deletes an organization, so this needs the database superuser.
It deletes only the IDs it is given, and only if every one of them still has a red-team name:
one that does not aborts the whole statement.
"""

from collections.abc import Awaitable, Callable, Sequence
from uuid import UUID

NAME_PATTERN = "^redteam-[0-9a-f]{16}$"


def statements(org_ids: Sequence[str]) -> list[str]:
    """Return the statements to run in one transaction, as superuser."""
    ids = ", ".join(f"'{UUID(org_id)}'" for org_id in org_ids)
    block = f"""
DO $purge$
DECLARE
    item text;
    ids uuid[] := ARRAY[{ids}]::uuid[];
BEGIN
    IF EXISTS (
        SELECT 1 FROM organizations WHERE id = ANY(ids) AND name !~ '{NAME_PATTERN}'
    ) THEN
        RAISE EXCEPTION 'refusing: not a red-team organization';
    END IF;
    FOR item IN
        SELECT table_name FROM information_schema.columns
        WHERE table_schema = 'public' AND column_name = 'org_id'
    LOOP
        EXECUTE format('DELETE FROM %I WHERE org_id = ANY($1)', item) USING ids;
    END LOOP;
    DELETE FROM organizations WHERE id = ANY(ids);
END
$purge$
"""  # noqa: S608 - the only values are parsed UUIDs and a fixed pattern
    # Append-only triggers and foreign keys are off for this transaction only.
    return ["SET LOCAL session_replication_role = replica", block]


async def purge(superuser: Callable[[str], Awaitable[object]], org_ids: Sequence[str]) -> None:
    """Delete ``org_ids`` with ``superuser``, which runs one SQL script."""
    if org_ids:
        script = ";\n".join(statements(org_ids))
        await superuser(f"BEGIN;\n{script};\nCOMMIT;")
