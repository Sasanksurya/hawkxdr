"""Start the test Postgres many times with little CPU and count the failed starts.

A slow manual check of ``postgres_server``; pytest does not collect it. From ``backend``::

    uv run python -m tests.stress_postgres_start --starts 15 --cpus 0.2

Only the container gets a CPU quota. Alembic runs at full speed, so it reaches a server
that is still starting, as it can on a loaded CI machine.
"""

import argparse
import re
import subprocess
import time

from tests.conftest import postgres_server


def _reason(error: Exception) -> str:
    """Return the last line of what Alembic printed, or of the error, without passwords."""
    printed = error.stderr if isinstance(error, subprocess.CalledProcessError) else None
    lines = (printed or str(error)).strip().splitlines()
    return re.sub(r"://[^\s@]*@", "://***@", lines[-1] if lines else type(error).__name__)


def main() -> int:
    """Run the starts, print each outcome and return 1 if any failed."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--starts", type=int, default=15)
    parser.add_argument("--cpus", type=float, default=0.2, help="CPUs the container may use")
    options = parser.parse_args()

    failed = 0
    for number in range(1, options.starts + 1):
        began = time.monotonic()
        try:
            with postgres_server(options.cpus):
                outcome = "ok"
        except Exception as error:  # every kind of failed start is counted
            failed += 1
            outcome = f"FAILED: {_reason(error)}"
        print(f"start {number:2}: {time.monotonic() - began:5.1f}s {outcome}", flush=True)
    print(f"{failed} of {options.starts} starts failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
