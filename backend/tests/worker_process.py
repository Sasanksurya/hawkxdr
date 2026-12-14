"""The real worker process with a slow handler, for tests that signal it.

It prints ``started`` when the handler begins and sleeps ``HANDLER_SLEEP_SECONDS``.
"""

import asyncio
import os

from hawkxdr.workers import HandlerContext, registry
from hawkxdr.workers.__main__ import main


@registry.register("slow")
async def slow(context: HandlerContext) -> None:
    print("started", flush=True)
    await asyncio.sleep(float(os.environ["HANDLER_SLEEP_SECONDS"]))


if __name__ == "__main__":
    main()
