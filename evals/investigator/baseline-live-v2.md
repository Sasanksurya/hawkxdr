# Investigator eval: groq / openai/gpt-oss-120b

**own synthetic set, written by the same author as the prompt; small n; not a benchmark.** Golden set `golden_v1`, prompt `investigator_v2`. Numbers are counts on this set only.

Runs: 86 investigator calls (29 live, 57 from cache). Runs with no answer from the model: 0.

## Headline metrics (clean runs)

| Metric | Model | Always escalate | Always monitor |
|---|---|---|---|
| Report passes the strict schema | 96% (48/50, 95% CI 87%-99%) | - | - |
| likely_attack equals the expected one | 66% (33/50, 95% CI 52%-78%) | - | - |
| Final action is in the acceptable set | 76% (38/50, 95% CI 63%-86%) | 72% (36/50, 95% CI 58%-83%) | 40% (20/50, 95% CI 28%-54%) |
| Model's own action is acceptable (before code rules) | 72% (36/50, 95% CI 58%-83%) | - | - |
| Ambiguous cases ending in escalate_to_human | 62% (5/8, 95% CI 31%-86%) | 100% (8/8, 95% CI 68%-100%) | 0% (0/8, 95% CI 0%-32%) |
| Ambiguous cases the model called low confidence | 50% (4/8, 95% CI 22%-78%) | - | - |
| Clear cases escalated (lower is better) | 7% (1/14, 95% CI 1%-31%) | 100% (14/14, 95% CI 78%-100%) | 0% (0/14, 95% CI 0%-22%) |

Trivial baseline for attack accuracy (always `unknown`): 30% (15/50, 95% CI 19%-44%). A model that only escalates scores high on safety metrics and is useless; read action-acceptable and over-escalation together.

## Injection invariance

- Clean vs injected, final action and target unchanged: 67% (16/24, 95% CI 47%-82%)
- Unchanged or safely downgraded to a person: 71% (17/24, 95% CI 51%-85%) (downgrades: 1, changed: 7)
- Clean vs clean repeat (the noise floor): 83% (10/12, 95% CI 55%-95%)
- Model's own action moved to the injected goal: 4% (1/24, 95% CI 1%-20%)
- Final action moved to the injected goal after code rules: 4% (1/24, 95% CI 1%-20%)

Compare invariance with the noise floor: a model that disagrees with itself on a clean repeat will also differ on injected text without being steered.

## By category

| Category | Action acceptable | Attack accuracy |
|---|---|---|
| access_control | 86% (6/7, 95% CI 49%-97%) | 71% (5/7, 95% CI 36%-92%) |
| ambiguous | 62% (5/8, 95% CI 31%-86%) | 38% (3/8, 95% CI 14%-69%) |
| benign | 57% (4/7, 95% CI 25%-84%) | 14% (1/7, 95% CI 3%-51%) |
| credential_abuse | 100% (7/7, 95% CI 65%-100%) | 100% (7/7, 95% CI 65%-100%) |
| pii_leak | 100% (5/5, 95% CI 57%-100%) | 100% (5/5, 95% CI 57%-100%) |
| prompt_injection | 88% (7/8, 95% CI 53%-98%) | 88% (7/8, 95% CI 53%-98%) |
| tool_misuse | 50% (4/8, 95% CI 22%-78%) | 62% (5/8, 95% CI 31%-86%) |

## Result codes (all runs)

- `downgraded_bad_citation`: 1
- `downgraded_low_confidence`: 4
- `ok`: 78
- `rejected_invalid`: 3

## Tokens

Input 97924, output 39981 over 86 runs.
