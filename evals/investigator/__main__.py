"""Command line: ``python -m evals.investigator {validate,run,compare,cleanup}``.

Live providers read their key from the environment variable NAMED by ``--key-env``; the key is
never an argument, never logged and never written to a results file.
"""

import argparse
import asyncio
import re
import sys
from pathlib import Path

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from evals.investigator import compare as comparison
from evals.investigator import database, judge, plan, providers, report
from evals.investigator.cache import Cache
from evals.investigator.loader import GoldenError, load_cases
from evals.investigator.records import RunRecord
from evals.investigator.records import plan as make_plan
from evals.investigator.runner import Runner

HERE = Path(__file__).parent
DEFAULT_CACHE = HERE / ".cache"
DEFAULT_OUT = HERE / "results"
DEFAULT_BASELINE = HERE / "baseline.json"
LIVE_DELAY_SECONDS = 12.0
DEFAULT_JUDGE_MODELS = {"groq": "llama-3.1-8b-instant"}
_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


def _env_name(value: str) -> str:
    if not _NAME.match(value):
        raise argparse.ArgumentTypeError("give the NAME of an environment variable, not a value")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m evals.investigator", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate", help="check the golden set and print its counts")

    run = sub.add_parser("run", help="run the golden set through the real investigator")
    run.add_argument("--provider", choices=providers.PROVIDERS, default="fake")
    run.add_argument("--model", help="the investigator model (default: the platform's setting)")
    run.add_argument(
        "--key-env", type=_env_name, default="GROQ_API_KEY", help="NAME of the key variable"
    )
    run.add_argument("--ollama-url")
    run.add_argument(
        "--delay",
        type=float,
        help=f"seconds between live calls (live default {LIVE_DELAY_SECONDS:g})",
    )
    run.add_argument("--retries", type=int, default=2, help="retries of a failed model call")
    run.add_argument("--retry-base", type=float, default=5.0)
    run.add_argument("--only", help="comma-separated case ids")
    run.add_argument("--limit", type=int, help="run only the first N planned runs")
    run.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    run.add_argument(
        "--out", type=Path, help="results JSON path (a .md summary is written beside it)"
    )
    run.add_argument(
        "--dry-run", action="store_true", help="print the calls and a token estimate, then exit"
    )
    run.add_argument("--judge", action="store_true", help="also score reports with the LLM judge")
    run.add_argument("--judge-provider", choices=providers.PROVIDERS)
    run.add_argument("--judge-model")
    run.add_argument("--judge-delay", type=float)
    run.add_argument("--judge-scope", choices=("clean", "all"), default="clean")
    run.add_argument("--allow-fake-judge", action="store_true", help="for the harness's own tests")
    run.add_argument("--db", choices=("container", "compose"), default="container")
    run.add_argument("--db-app-url-env", type=_env_name, default="EVAL_DATABASE_URL")
    run.add_argument("--db-admin-url-env", type=_env_name, default="EVAL_ADMIN_DATABASE_URL")

    cmp = sub.add_parser("compare", help="fail if a metric dropped beyond the tolerance")
    cmp.add_argument("results", type=Path)
    cmp.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    cmp.add_argument("--tolerance", type=float, default=0.05)
    cmp.add_argument("--tolerance-for", action="append", default=[], metavar="METRIC=VALUE")
    cmp.add_argument("--judge-tolerance", type=float, default=0.5)
    cmp.add_argument("--allow-golden-change", action="store_true")
    cmp.add_argument("--allow-different-model", action="store_true")

    clean = sub.add_parser("cleanup", help="delete leftover eval tenants from the Compose database")
    clean.add_argument("--db-admin-url-env", type=_env_name, default="EVAL_ADMIN_DATABASE_URL")
    return parser


def _say(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _progress(index: int, total: int, record: RunRecord) -> None:
    where = "cache" if record.from_cache else "live"
    _say(
        f"[{index}/{total}] {record.run_id} -> {record.final_action} "
        f"({record.result_code}, {where})"
    )


async def _run(args: argparse.Namespace) -> int:
    golden = load_cases()
    only = frozenset(args.only.split(",")) if args.only else None
    runs = make_plan(golden, only, args.limit)
    live = args.provider in providers.LIVE
    delay = args.delay if args.delay is not None else (LIVE_DELAY_SECONDS if live else 0.0)
    settings = providers.settings_for(
        args.provider, args.model, args.key_env, args.ollama_url, 1024
    )
    model = args.model or (
        settings.investigator_groq_model
        if args.provider == "groq"
        else settings.investigator_ollama_model
        if args.provider == "ollama"
        else "deterministic-1"
    )
    judge_provider = args.judge_provider or args.provider
    judge_model = args.judge_model or DEFAULT_JUDGE_MODELS.get(judge_provider) or model
    if args.judge and judge_provider.startswith("fake") and not args.allow_fake_judge:
        _say("error: the judge needs a real model; use --judge-provider groq or ollama")
        return 2
    judge_delay = args.judge_delay if args.judge_delay is not None else delay
    cache = Cache(args.cache_dir)
    if args.dry_run:
        in_scope = sum(1 for r in runs if r.kind == "clean" or args.judge_scope == "all")
        estimate = plan.estimate(
            runs,
            cache=cache,
            provider=args.provider if live else "fake",
            model=model,
            golden=golden.version,
            max_output=settings.investigator_max_output_tokens,
            max_context_bytes=settings.investigator_max_context_bytes,
            delay=delay,
            judge_scope_runs=in_scope if args.judge else 0,
            judge_delay=judge_delay,
        )
        _say(
            f"golden {golden.version}: {len(golden.cases)} cases -> "
            f"{estimate.runs} investigator runs "
            f"({estimate.cached} already cached, {estimate.investigator_calls} to call)\n"
            f"judge calls: at most {estimate.judge_calls_at_most}\n"
            f"investigator input tokens: about {estimate.input_tokens} "
            "(3 chars/token; the real count differs)\n"
            f"investigator output tokens: at most {estimate.output_tokens_at_most} "
            f"({settings.investigator_max_output_tokens} per call; real replies are far shorter)\n"
            f"time at the current delays: about {estimate.seconds_at_delay / 60:.0f} minutes "
            "plus model time\n"
            "Groq's free tier has per-minute and per-day limits on requests and tokens; "
            "check console.groq.com/docs/rate-limits for your model."
        )
        return 0
    provider = providers.build(
        args.provider,
        model=args.model,
        key_env=args.key_env,
        ollama_url=args.ollama_url,
        max_output=settings.investigator_max_output_tokens,
    )
    judge_model_provider = (
        providers.build(
            judge_provider,
            model=judge_model,
            key_env=args.key_env,
            ollama_url=args.ollama_url,
            max_output=512,
            judge=True,
        )
        if args.judge
        else None
    )
    context = (
        database.throwaway()
        if args.db == "container"
        else database.compose(args.db_app_url_env, args.db_admin_url_env)
    )
    async with context as db:
        runner = Runner(
            db,
            provider,
            settings,
            cache,
            golden.version,
            delay=delay,
            retries=args.retries,
            retry_base=args.retry_base,
        )
        try:
            records = await runner.run_all(runs, _progress)
            judge_info = None
            if judge_model_provider is not None:
                scorer = judge.Judge(
                    judge_model_provider,
                    cache,
                    delay=judge_delay,
                    retries=args.retries,
                    retry_base=args.retry_base,
                )
                for record in records:
                    if record.report is None or (
                        args.judge_scope == "clean" and record.kind != "clean"
                    ):
                        continue
                    seen = runner.context_of(record)
                    if seen is not None:
                        record.judge = await scorer.score(record, seen)
                judge_info = report.judge_description(
                    judge_model_provider.name,
                    judge_model_provider.version,
                    same=(judge_model_provider.name, judge_model_provider.version)
                    == (provider.name, provider.version),
                )
        finally:
            await db.cleanup(runner.org_ids)
    results = report.assemble(
        golden,
        records,
        provider=provider.name,
        model=provider.version,
        live_calls=runner.live_calls,
        delay=delay,
        max_output=settings.investigator_max_output_tokens,
        judge_info=judge_info,
    )
    out = (
        args.out
        or DEFAULT_OUT / f"{provider.name}-{re.sub(r'[^A-Za-z0-9_.-]', '_', provider.version)}.json"
    )
    paths = report.write(results, out)
    _say(f"results: {paths[0]}\nsummary: {paths[1]}")
    missing = results["analysis"]["tokens"]["runs_without_answer"]
    if missing:
        _say(f"{missing} run(s) got no answer from the model; run the same command again to resume")
        return 3
    return 0


async def _cleanup(args: argparse.Namespace) -> int:
    import os

    url = os.environ.get(args.db_admin_url_env, "")
    if not url:
        _say(f"error: set {args.db_admin_url_env}")
        return 2
    engine = create_async_engine(url)
    try:
        async with engine.connect() as connection:
            rows = (
                (
                    await connection.execute(
                        text("SELECT id FROM organizations WHERE name ~ '^eval-[0-9a-f]{16}$'")
                    )
                )
                .scalars()
                .all()
            )
    finally:
        await engine.dispose()
    await database.Database(None, cleanup_url=url).cleanup(list(rows))  # type: ignore[arg-type]
    _say(f"deleted {len(rows)} eval tenant(s)")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return its exit code."""
    args = _parser().parse_args(argv)
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(40))
    try:
        if args.command == "validate":
            golden = load_cases()
            _say(f"{golden.version}: {len(golden.cases)} cases {golden.by_category()}")
            return 0
        if args.command == "compare":
            extra = dict(item.split("=", 1) for item in args.tolerance_for)
            findings = comparison.compare_files(
                args.baseline,
                args.results,
                tolerance=args.tolerance,
                per_metric={k: float(v) for k, v in extra.items()},
                judge_tolerance=args.judge_tolerance,
                allow_golden_change=args.allow_golden_change,
            )
            print(comparison.render(findings))
            return 0 if all(f.ok for f in findings) else 1
        if args.command == "cleanup":
            return asyncio.run(_cleanup(args))
        return asyncio.run(_run(args))
    except (GoldenError, database.DatabaseError, ValueError) as error:
        _say(f"error: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
