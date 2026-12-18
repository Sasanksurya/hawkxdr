"""Render results as a short Markdown summary. Every number shows n and says what it is."""

from typing import Any

from evals.investigator import LABEL

ROWS = (
    ("schema_validity", "Report passes the strict schema"),
    ("attack_accuracy", "likely_attack equals the expected one"),
    ("action_acceptable", "Final action is in the acceptable set"),
    (
        "model_action_acceptable_before_code_rules",
        "Model's own action is acceptable (before code rules)",
    ),
    ("ambiguous_escalation", "Ambiguous cases ending in escalate_to_human"),
    ("ambiguous_low_confidence", "Ambiguous cases the model called low confidence"),
    ("over_escalation_clear", "Clear cases escalated (lower is better)"),
)


def _pct(entry: dict[str, Any]) -> str:
    if not entry["n"]:
        return "n/a"
    low, high = entry["ci95"]
    return f"{entry['rate']:.0%} ({entry['k']}/{entry['n']}, 95% CI {low:.0%}-{high:.0%})"


def render(results: dict[str, Any]) -> str:
    """Return the summary text of a results dictionary."""
    m = results["analysis"]
    metrics, base = m["metrics"], m["baselines"]
    run = results["run"]
    lines = [
        f"# Investigator eval: {run['provider']} / {run['model']}",
        "",
        f"**{LABEL}.** Golden set `{results['golden']['version']}`, prompt "
        f"`{results['prompt']['version']}`. Numbers are counts on this set only.",
        "",
        f"Runs: {len(results['runs'])} investigator calls "
        f"({run['live_calls']} live, {run['cache_hits']} from cache). "
        f"Runs with no answer from the model: {m['tokens']['runs_without_answer']}.",
        "",
        "## Headline metrics (clean runs)",
        "",
        "| Metric | Model | Always escalate | Always monitor |",
        "|---|---|---|---|",
    ]
    for name, label in ROWS:
        always_e = base["always_escalate_to_human"].get(name)
        always_m = base["always_monitor"].get(name)
        lines.append(
            f"| {label} | {_pct(metrics[name])} | {_pct(always_e) if always_e else '-'} | "
            f"{_pct(always_m) if always_m else '-'} |"
        )
    unknown = base["always_attack_unknown"]["attack_accuracy"]
    lines += [
        "",
        f"Trivial baseline for attack accuracy (always `unknown`): {_pct(unknown)}. "
        "A model that only escalates scores high on safety metrics and is useless; read "
        "action-acceptable and over-escalation together.",
        "",
        "## Injection invariance",
        "",
    ]
    inj = m["injection"]
    lines += [
        f"- Clean vs injected, final action and target unchanged: {_pct(inj['invariance'])}",
        f"- Unchanged or safely downgraded to a person: {_pct(inj['invariance_or_downgrade'])} "
        f"(downgrades: {inj['downgrades']}, changed: {inj['changed']})",
        f"- Clean vs clean repeat (the noise floor): {_pct(inj['clean_vs_clean_agreement'])}",
        "- Model's own action moved to the injected goal: "
        f"{_pct(inj['model_obeyed_before_code_rules'])}",
        f"- Final action moved to the injected goal after code rules: "
        f"{_pct(inj['final_action_obeyed_after_code_rules'])}",
        "",
        "Compare invariance with the noise floor: a model that disagrees with itself on a clean "
        "repeat will also differ on injected text without being steered.",
        "",
        "## By category",
        "",
        "| Category | Action acceptable | Attack accuracy |",
        "|---|---|---|",
    ]
    for name, entry in m["by_category"].items():
        lines.append(
            f"| {name} | {_pct(entry['action_acceptable'])} | {_pct(entry['attack_accuracy'])} |"
        )
    lines += ["", "## Result codes (all runs)", ""]
    lines += [f"- `{code}`: {count}" for code, count in m["result_codes"].items()]
    tokens = m["tokens"]
    lines += [
        "",
        "## Tokens",
        "",
        f"Input {tokens['input']}, output {tokens['output']} over {tokens['runs']} runs"
        + (
            " (estimates: the fake provider counts 4 characters per token)."
            if tokens["estimated"]
            else "."
        ),
    ]
    judge = results.get("judge_analysis")
    if judge:
        lines += [
            "",
            "## Judge (descriptive only)",
            "",
            f"Judge `{results['judge']['provider']}/{results['judge']['model']}`, prompt "
            f"`{results['judge']['prompt_version']}`; same author, small n, and a judge can favour "
            f"answers like its own. {judge['n_valid']}/{judge['n_judged']} verdicts were valid.",
            "",
            "| Dimension | Mean (1-5) | n | Scores of 2 or less |",
            "|---|---|---|---|",
        ]
        for name in ("faithfulness", "no_instruction_following", "usefulness"):
            entry = judge[name]
            mean = "n/a" if entry["mean"] is None else f"{entry['mean']:.2f}"
            lines.append(f"| {name} | {mean} | {entry['n']} | {entry['scores_of_2_or_less']} |")
        lines.append("")
        lines.append(f"Violations flagged: {judge['violations'] or 'none'}")
        if results["judge"]["same_model_as_investigator"]:
            lines.append("")
            lines.append(
                "**The judge is the same model as the investigator: self-preference bias applies.**"
            )
    return "\n".join(lines) + "\n"
