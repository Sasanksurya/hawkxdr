"""Check content with the inline guard before a model or tool uses it.

Reads HAWKXDR_URL (optional), HAWKXDR_API_KEY (scope ``guard:check``),
HAWKXDR_KEY_ID and HAWKXDR_SIGNING_SECRET from the environment.
"""

import asyncio
import os

from hawkxdr_sdk import GuardResult, HawkXDRClient, Signer


def report(label: str, result: GuardResult) -> None:
    """Print what to do, without the checked content."""
    verdict = "proceed" if result.allowed else "stop"
    rules = ", ".join(match.rule_id for match in result.matches) or "none"
    print(f"{label}: {result.action} ({verdict}), rules: {rules}")
    if result.would_have_action is not None:
        print(f"  dry run: would have been {result.would_have_action}")
    if result.client_failure is not None:
        print(f"  no decision from the server: {result.client_failure}")


async def main() -> None:
    """Check a user prompt and a tool call."""
    signer = Signer(
        api_key=os.environ["HAWKXDR_API_KEY"],
        key_id=os.environ["HAWKXDR_KEY_ID"],
        signing_secret=os.environ["HAWKXDR_SIGNING_SECRET"],
    )
    url = os.environ.get("HAWKXDR_URL", "http://127.0.0.1:8000")
    # Closed: if HawkXDR cannot be reached, the content does not pass.
    async with HawkXDRClient(url, signer, guard_fail_mode="closed") as client:
        report("prompt", await client.guard.check("input", "What is the weather today?"))
        report(
            "tool call",
            await client.guard.check(
                "tool_call",
                "",
                tool={"name": "read_file", "arguments": {"path": "../../etc/passwd"}},
                session_id="example-session",
                actor_id="example-agent",
            ),
        )


if __name__ == "__main__":
    asyncio.run(main())
