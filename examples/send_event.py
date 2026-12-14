"""Send one signed event.

Reads HAWKXDR_URL (optional), HAWKXDR_API_KEY, HAWKXDR_KEY_ID and
HAWKXDR_SIGNING_SECRET from the environment.
"""

import asyncio
import os
from datetime import UTC, datetime
from uuid import uuid4

from hawkxdr_sdk import HawkXDRClient, Signer


async def main() -> None:
    """Send a sample login event and print the result."""
    signer = Signer(
        api_key=os.environ["HAWKXDR_API_KEY"],
        key_id=os.environ["HAWKXDR_KEY_ID"],
        signing_secret=os.environ["HAWKXDR_SIGNING_SECRET"],
    )
    url = os.environ.get("HAWKXDR_URL", "http://127.0.0.1:8000")
    async with HawkXDRClient(url, signer) as client:
        results = await client.send_events(
            [
                {
                    "event_id": uuid4().hex,
                    "type": "auth.login",
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "actor": {"type": "user", "id": "example-user"},
                    "attributes": {"outcome": "success"},
                }
            ]
        )
    for result in results:
        print(f"{result.event_id}: {result.status}")


if __name__ == "__main__":
    asyncio.run(main())
