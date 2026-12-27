# hawkxdr-sdk

An async Python client for a [HawkXDR](https://github.com/Sasanksurya/hawkxdr) server. It sends
signed events and asks the inline guard whether content may pass. Python 3.12 or newer, fully
typed.

This is an early version (0.x): the interface can change between minor versions.

## Install

It is not on PyPI. Each [GitHub Release](https://github.com/Sasanksurya/hawkxdr/releases) has the
wheel and the source archive; download the wheel and install it:

```bash
pip install ./hawkxdr_sdk-0.1.0-py3-none-any.whl
```

From a clone of the repository: `pip install ./sdk`.

## Example

You need a running server, an API key with the scopes `guard:check` and `events:write`, and a
signing secret. The [quick start](https://github.com/Sasanksurya/hawkxdr#quick-start) makes all
three.

```python
import asyncio
import os
from datetime import UTC, datetime
from uuid import uuid4

from hawkxdr_sdk import HawkXDRClient, Signer


async def main() -> None:
    signer = Signer(
        api_key=os.environ["HAWKXDR_API_KEY"],
        key_id=os.environ["HAWKXDR_KEY_ID"],
        signing_secret=os.environ["HAWKXDR_SIGNING_SECRET"],
    )
    url = os.environ.get("HAWKXDR_URL", "http://127.0.0.1:8000")
    async with HawkXDRClient(url, signer, guard_fail_mode="closed") as client:
        # Ask before the model sees the text.
        result = await client.guard.check("input", "What is the weather today?")
        if not result.allowed:
            print("blocked:", [match.rule_id for match in result.matches], result.client_failure)
            return
        print("allowed:", result.action)

        # Report what happened. Sending the same event_id again is safe.
        for sent in await client.send_events(
            [
                {
                    "event_id": uuid4().hex,
                    "type": "ai.input",
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "actor": {"type": "user", "id": "example-user"},
                    "attributes": {"content": "What is the weather today?"},
                }
            ]
        ):
            print(sent.event_id, sent.status)


asyncio.run(main())
```

## What to know

- **Pass content on only when `result.allowed` is true.** `allow` and `alert` pass; `block` does
  not. `result.matches` names the rules that matched.
- **Stages:** `input` (to the model), `output` (from it) and `tool_call`, which takes
  `tool={"name": ..., "arguments": {...}}`.
- **When the server gives no decision**, `guard_fail_mode` answers: `closed` (the default) blocks,
  `open` allows. `result.client_failure` says why, for example `timeout` or `http_503`. A check
  waits `guard_timeout_seconds` (0.5 by default).
- **`HawkXDRError`** means the server refused the request: `send_events` raises it for every answer
  but 202, a guard check only when the request itself is wrong, such as a bad key.
- **Event types:** `auth.login`, `auth.login_failed`, `data.record_access`, `ai.input`, `ai.output`
  and `ai.tool_call`. Never put a password or token in an event.
- **Use one client per application**, open for as long as the application runs. Close it with
  `async with` or `aclose()`.

## License

[Apache-2.0](https://github.com/Sasanksurya/hawkxdr/blob/main/LICENSE)
