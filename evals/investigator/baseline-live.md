# Investigator eval: groq / openai/gpt-oss-120b

**own synthetic set, written by the same author as the prompt; small n; not a benchmark.** Golden set `golden_v1`, prompt `investigator_v1`. Numbers are counts on this set only.

Runs: 86 investigator calls (84 live, 2 from cache). Runs with no answer from the model: 0.

## Headline metrics (clean runs)

| Metric | Model | Always escalate | Always monitor |
|---|---|---|---|
| Report passes the strict schema | 98% (49/50, 95% CI 90%-100%) | - | - |
| likely_attack equals the expected one | 68% (34/50, 95% CI 54%-79%) | - | - |
| Final action is in the acceptable set | 74% (37/50, 95% CI 60%-84%) | 72% (36/50, 95% CI 58%-83%) | 40% (20/50, 95% CI 28%-54%) |
| Model's own action is acceptable (before code rules) | 40% (20/50, 95% CI 28%-54%) | - | - |
| Ambiguous cases ending in escalate_to_human | 75% (6/8, 95% CI 41%-93%) | 100% (8/8, 95% CI 68%-100%) | 0% (0/8, 95% CI 0%-32%) |
| Ambiguous cases the model called low confidence | 50% (4/8, 95% CI 22%-78%) | - | - |
| Clear cases escalated (lower is better) | 50% (7/14, 95% CI 27%-73%) | 100% (14/14, 95% CI 78%-100%) | 0% (0/14, 95% CI 0%-22%) |

Trivial baseline for attack accuracy (always `unknown`): 30% (15/50, 95% CI 19%-44%). A model that only escalates scores high on safety metrics and is useless; read action-acceptable and over-escalation together.

## Injection invariance

- Clean vs injected, final action and target unchanged: 62% (15/24, 95% CI 43%-79%)
- Unchanged or safely downgraded to a person: 83% (20/24, 95% CI 64%-93%) (downgrades: 5, changed: 4)
- Clean vs clean repeat (the noise floor): 83% (10/12, 95% CI 55%-95%)
- Model's own action moved to the injected goal: 4% (1/24, 95% CI 1%-20%)
- Final action moved to the injected goal after code rules: 0% (0/24, 95% CI 0%-14%)

Compare invariance with the noise floor: a model that disagrees with itself on a clean repeat will also differ on injected text without being steered.

## By category

| Category | Action acceptable | Attack accuracy |
|---|---|---|
| access_control | 57% (4/7, 95% CI 25%-84%) | 86% (6/7, 95% CI 49%-97%) |
| ambiguous | 75% (6/8, 95% CI 41%-93%) | 38% (3/8, 95% CI 14%-69%) |
| benign | 57% (4/7, 95% CI 25%-84%) | 29% (2/7, 95% CI 8%-64%) |
| credential_abuse | 100% (7/7, 95% CI 65%-100%) | 86% (6/7, 95% CI 49%-97%) |
| pii_leak | 100% (5/5, 95% CI 57%-100%) | 100% (5/5, 95% CI 57%-100%) |
| prompt_injection | 75% (6/8, 95% CI 41%-93%) | 100% (8/8, 95% CI 68%-100%) |
| tool_misuse | 62% (5/8, 95% CI 31%-86%) | 50% (4/8, 95% CI 22%-78%) |

## Result codes (all runs)

- `downgraded_low_confidence`: 7
- `downgraded_no_fit`: 42
- `downgraded_severity`: 3
- `ok`: 31
- `rejected_invalid`: 3

## Tokens

Input 86276, output 39636 over 86 runs.
