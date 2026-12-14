"""Report five failed logins, which open one incident.

Reads HAWKXDR_URL (optional), HAWKXDR_API_KEY, HAWKXDR_KEY_ID and
HAWKXDR_SIGNING_SECRET from the environment.

Send one such event for every failed sign-in. ``actor.id`` is the account that was
tried and ``source`` where the attempt came from. Never include what was typed as
the password.
"""

import asyncio
import os
from datetime import UTC, datetime
from uuid import uuid4

from hawkxdr_sdk import Event, HawkXDRClient, Signer


def failed_login(account: str, source: str) -> Event:
    """Return one ``auth.login_failed`` event."""
    return {
        "event_id": uuid4().hex,
        "type": "auth.login_failed",
        "occurred_at": datetime.now(UTC).isoformat(),
        "actor": {"type": "user", "id": account},
        "source": source,
    }


async def main() -> None:
    """Send a burst of failures for one account and print the results."""
    signer = Signer(
        api_key=os.environ["HAWKXDR_API_KEY"],
        key_id=os.environ["HAWKXDR_KEY_ID"],
        signing_secret=os.environ["HAWKXDR_SIGNING_SECRET"],
    )
    url = os.environ.get("HAWKXDR_URL", "http://127.0.0.1:8000")
    async with HawkXDRClient(url, signer) as client:
        for result in await client.send_events(
            [failed_login("example-user", "203.0.113.7") for _ in range(5)]
        ):
            print(f"{result.event_id}: {result.status}")


if __name__ == "__main__":
    asyncio.run(main())
