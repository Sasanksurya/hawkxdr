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
