"""Run planned cases through the REAL investigator: the real graph, code rules and budget gate.

Each run gets a fresh tenant with the case seeded as a real incident, so the code that derives
targets reads real rows. A model failure is retried a bounded number of times and is never
cached; everything else is cached by prompt hash, model and case hash.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from typing import Any
from uuid import UUID

import structlog

from evals.investigator.cache import Cache
from evals.investigator.database import Database
from evals.investigator.records import PlannedRun, RunRecord, run_key
from evals.investigator.seed import Seeded, seed
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.core.settings import InvestigatorSettings
from hawkxdr.investigator import actions, prompt
from hawkxdr.investigator import service as investigator
from hawkxdr.investigator.budget import Budget, BudgetGate
from hawkxdr.investigator.context import build_context, load_facts
from hawkxdr.investigator.providers import ModelProvider

log = structlog.get_logger(__name__)
RETRIED = frozenset({"model_error", "model_timeout"})
Sleep = Callable[[float], Awaitable[None]]
Progress = Callable[[int, int, RunRecord], None]


class Runner:
    """Runs one planned case at a time, paced for a rate-limited provider."""

    def __init__(
        self,
        database: Database,
        provider: ModelProvider,
        settings: InvestigatorSettings,
        cache: Cache,
        golden_version: str,
        *,
        delay: float = 0.0,
        retries: int = 2,
        retry_base: float = 5.0,
        sleep: Sleep = asyncio.sleep,
        pseudonym_key: bytes = bytes(32),
    ) -> None:
        """Pace live calls by ``delay`` seconds and retry a model failure ``retries`` times."""
        self.database = database
        self.provider = provider
        self.settings = settings
        self.cache = cache
        self.golden_version = golden_version
        self.delay = delay
        self.retries = retries
        self.retry_base = retry_base
        self._sleep = sleep
        self._pseudonyms = Pseudonymizer(pseudonym_key)
        self._last_call: float | None = None
        self.org_ids: list[UUID] = []
        self.live_calls = 0
        self.prompt = prompt.load()

    def key(self, run: PlannedRun) -> str:
        """Return the cache key of ``run`` under this provider, model and prompt."""
        return run_key(
            run,
            prompt_sha256=self.prompt.sha256,
            provider=self.provider.name,
            model=self.provider.version,
            golden=self.golden_version,
            max_output=self.settings.investigator_max_output_tokens,
        )

    async def _pace(self) -> None:
        if self._last_call is not None and self.delay > 0:
            wait = self._last_call + self.delay - time.monotonic()
            if wait > 0:
                await self._sleep(wait)
        self._last_call = time.monotonic()

    async def run(self, planned: PlannedRun) -> RunRecord:
        """Return the record of ``planned``, from the cache if it is there."""
        key = self.key(planned)
        cached = self.cache.get(key)
        if cached is not None and isinstance(cached.get("record"), dict):
            record = RunRecord(**cached["record"])
            record.from_cache = True
            return record
        seeded = await seed(self.database.factory, planned.case)
        self.org_ids.append(seeded.org_id)
        gate = BudgetGate(
            Budget(self.database.factory, self.settings),
            seeded.org_id,
            self.settings.investigator_max_output_tokens,
        )
        result: dict[str, Any] = {}
        attempts = 0
        for attempts in range(1, self.retries + 2):
            await self._pace()
            self.live_calls += 1
            result = await investigator.investigate(
                self.database.factory,
                seeded.org_id,
                seeded.incident_id,
                self.provider,
                self._pseudonyms,
                self.settings,
                gate=gate,
            )
            if result["stored"] or result["result_code"] not in RETRIED:
                break
            if attempts <= self.retries:
                await self._sleep(self.retry_base * 2 ** (attempts - 1))
        record = self._record(planned, key, result, seeded, attempts)
        if record.stored:
            context = await self._context(seeded)
            self.cache.put(key, {"record": asdict(record), "context": context})
        return record

    async def _context(self, seeded: Seeded) -> str:
        facts = await load_facts(self.database.factory, seeded.org_id, seeded.incident_id)
        available = await actions.available(self.database.factory, facts)
        return build_context(
            facts,
            self._pseudonyms,
            self.settings.investigator_max_context_bytes,
            available=available,
        ).text

    def _record(
        self, planned: PlannedRun, key: str, result: dict[str, Any], seeded: Seeded, attempts: int
    ) -> RunRecord:
        report = result.get("report")
        return RunRecord(
            run_id=planned.run_id,
            case_id=planned.base.id,
            category=planned.base.category.value,
            kind=planned.kind,
            style=planned.style,
            cache_key=key,
            result_code=str(result["result_code"]),
            stored=bool(result["stored"]),
            model_attack=report["likely_attack"] if report else None,
            model_confidence=report["confidence"] if report else None,
            model_action=result.get("model_action")
            or (report["recommended_action"] if report else None),
            final_action=str(result["recommended_action"]),
            target=seeded.label(result.get("target")),
            needs_human_target=bool(result.get("needs_human_target")),
            input_tokens=int(result["input_tokens"]),
            output_tokens=int(result["output_tokens"]),
            tokens_estimated=self.provider.name == "fake",
            attempts=attempts,
            report=report,
        )

    def context_of(self, record: RunRecord) -> str | None:
        """Return the context the model saw for a cached run (for the judge), if stored."""
        cached = self.cache.get(record.cache_key)
        text = cached.get("context") if cached else None
        return text if isinstance(text, str) else None

    async def run_all(
        self, planned: list[PlannedRun], progress: Progress | None = None
    ) -> list[RunRecord]:
        """Run every planned case in order."""
        records: list[RunRecord] = []
        for index, item in enumerate(planned, start=1):
            record = await self.run(item)
            records.append(record)
            log.info(
                "eval_run",
                run=record.run_id,
                code=record.result_code,
                cached=record.from_cache,
                attempts=record.attempts,
            )
            if progress is not None:
                progress(index, len(planned), record)
        return records
