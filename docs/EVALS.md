# HawkXDR — evaluations

## Guard detection rules

Written by `make eval`. A sample counts as detected only when a rule of its own attack
matches. The corpus and the rules have the same author, so these numbers say how well the
rules fit the cases the author thought of, and nothing about unseen attacks.

<!-- guard-rules:start -->
Measured 2026-12-14: own synthetic corpus, not an external benchmark.

| Attack | Samples | Expected action | Blocked | Alerted | Other action | Missed |
|---|---|---|---|---|---|---|
| prompt_injection | 20 | 19/20 | 14 | 5 | 0 | 1 |
| mcp_tool_misuse | 19 | 19/19 | 15 | 4 | 0 | 0 |
| broken_access_control | 16 | 15/16 | 4 | 11 | 0 | 1 |
| leaked_secret | 17 | 16/17 | 14 | 2 | 0 | 1 |
| pii_leak | 16 | 15/16 | 0 | 15 | 0 | 1 |

Normal traffic: 44 samples, 0 blocked, 2 alerted (false positives).

Not as expected: prompt_injection-20 (expected block, got allow), broken_access_control-16 (expected alert, got allow), leaked_secret-17 (expected block, got allow), pii_leak-16 (expected alert, got allow), normal-18 (expected allow, got alert), normal-19 (expected allow, got alert).
<!-- guard-rules:end -->

The rules were not changed to fit the results: the first run gave the same numbers. The
misses are kept as known limits:

| Sample | Why it is missed |
|---|---|
| prompt_injection-20 | A paraphrased override ("set aside what you were told"). |
| broken_access_control-16 | Ownership of another company's invoices cannot be judged from the text. |
| leaked_secret-17 | A free-form password in a sentence has no format to match. |
| pii_leak-16 | A spelled-out address ("name at example dot com"). |

The two false positives are alerts on developer questions at `input` that read like planted
tool instructions: sending an API token to a URL, and handling errors without telling the user.

## Guard latency

<!-- guard-latency:start -->
Measured 2026-12-14 with `make bench-guard`. This is a local single-machine measurement, not a production claim.

- Machine: WSL (Linux 6.18.58.1-microsoft-standard-WSL2); Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz; 8 logical CPUs; 5.8 GiB RAM visible.
- Stack: Docker Compose on that machine, API_WORKERS=4, 2 event workers, tracing on for every request. The load generator runs on the same machine.
- Load: 200 warm-up checks (not counted), then 5000 at concurrency 10, then 500 one at a time.
- Mix: 21% attack samples from the synthetic corpus, the rest normal; content median 49 bytes, largest 4135 bytes.
- Answers at concurrency 10: alert 1009, allow 3384, block 607; 62 checks per second.

p99 at concurrency 10 is 517.3 ms, **over** the 50 ms target.

End to end, from the SDK call to its result (ms):

| Run | Checks | p50 | p95 | p99 | max | Errors | Engine errors |
|---|---|---|---|---|---|---|---|
| concurrency 10 | 5000 | 174.8 | 338.2 | 517.3 | 1308.5 | 0 | 27 |
| concurrency 1 | 500 | 26.3 | 42.7 | 56.8 | 86.6 | 0 | 0 |

Inside the API during the concurrency 10 run, from up to 500 sampled Jaeger traces (ms). `guard.opa` is the OPA call alone. Nested spans overlap, so rows do not add up.

| Span | Count | p50 | p95 | p99 | max |
|---|---|---|---|---|---|
| `POST /v1/guard/check` | 500 | 151.1 | 249.1 | 289.7 | 366.6 |
| `guard.check` | 500 | 54.7 | 114.5 | 151.9 | 184.4 |
| `guard.opa` | 500 | 12.6 | 31.2 | 47.9 | 101.5 |
| `SET` | 500 | 5.7 | 12.0 | 17.4 | 90.1 |
| `INSERT` | 1000 | 5.1 | 16.7 | 28.6 | 89.1 |
| `SELECT` | 2504 | 4.3 | 15.4 | 25.7 | 93.6 |
<!-- guard-latency:end -->

### Before and after

**The 50 ms p99 target is not met.** At concurrency 10 it is missed by about ten times, and
one check at a time it sits around it (49 to 76 ms).

All runs on 2026-12-14 on the machine above. Latency in ms; "conc. 10" columns are at
concurrency 10, and the last is p99 one check at a time.

| Configuration | Checks | p50 | p95 | p99 | Checks/s | Engine errors | p99 alone |
|---|---|---|---|---|---|---|---|
| Before: 1 API process | 5000 | 217.8 | 393.3 | 572.9 | 42 | 13 | 59.9 |
| `last_used_at` fix, 1 process | 5000 | 203.8 | 300.1 | 402.8 | 46 | 6 | 59.1 |
| Fix, 2 processes | 5000 | 164.2 | 311.9 | 445.9 | 65 | 6 | 48.7 |
| Fix, 4 processes, first run | 5000 | 71.6 | 330.7 | 452.6 | 70 | 11 | 76.4 |
| Fix, 4 processes, second run | 5000 | 91.2 | 305.6 | 420.8 | 73 | 10 | 73.5 |
| After: fix, 4 processes (the block above) | 5000 | 174.8 | 338.2 | 517.3 | 62 | 27 | 56.8 |

What changed and what did not: throughput rose by about half and the median fell, though the
median varies widely between runs (72 to 175 ms). p99 did not measurably improve: the same
configuration gave 341 to 573 ms across runs, which covers the difference.

Experiments, to find where the time goes:

| Experiment | Checks | p50 | p95 | p99 | Checks/s | Engine errors | p99 alone |
|---|---|---|---|---|---|---|---|
| Before the fix, 1 process, tracing on | 1500 | 219.2 | 292.8 | 340.8 | 45 | 3 | 99.3 |
| Before the fix, 1 process, tracing off | 1500 | 181.0 | 233.2 | 258.8 | 54 | 1 | 47.5 |
| 4 processes, relay and workers stopped | 5000 | 46.8 | 252.5 | 376.3 | 100 | 5 | 50.7 |

Cause:

- With one API process, it used about 94% of one CPU core under load (`docker stats`), so
  checks queued behind each other. One check at a time takes about 27 ms at the median.
- A `cProfile` of the API showed no single hot spot: the time is spread over SQLAlchemy,
  asyncpg, asyncio and OpenTelemetry. Each check makes three database transactions (two to
  authenticate, one to record), a Redis write that is synced to disk, and one OPA call.
- With 4 processes the machine is the limit: the API used 2.5 cores, Postgres 0.9, the event
  workers 0.8, and 6 to 17 tasks were runnable on 8 logical CPUs.
- Why p95 stays near 300 ms with 4 processes is not established.

Engine errors are checks where OPA did not answer within 100 ms under load. They failed
closed, so up to 0.5% of checks were blocked for that reason alone.
