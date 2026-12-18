"""The investigator's message processor: one investigation per incident message.

Order of work, each step ending the message or going on:

1. Not an incident message: done. Organization not switched on: done, and nothing is read,
   stored or sent (a later switch-on can still investigate, because no result blocks it).
2. A result for this incident, prompt version and severity exists: done (a redelivery).
3. Evidence still pending: ``RetryLater`` until ``INVESTIGATOR_EVIDENCE_WAIT_SECONDS`` after
   the message was made. The wait is measured in time, not in deliveries, and the dead-letter
   limit is validated to leave room for it. After it, investigate anyway: without evidence the
   result is ``escalate_to_human``.
4. Take the claim. Held by another worker: ``RetryLater`` (that worker's result ends the message).
5. Reserve budget, call the model, record the tokens (in the graph). A model failure is retried
   after a backoff up to ``INVESTIGATOR_MODEL_MAX_ATTEMPTS`` times in all; after that it is
   stored as ``escalate_to_human`` for a person. An error of the database or of the bus is
   raised, and the worker retries it and dead-letters it like any other message.

Nothing here logs or raises with evidence, model output or an ID value of the evidence.
"""

from datetime import UTC, datetime, timedelta

import structlog

from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.settings import InvestigatorWorkerSettings
from hawkxdr.event_bus import Delivery, Envelope
from hawkxdr.event_bus.topics import INCIDENT_TYPES
from hawkxdr.investigator import claims, graph, metrics, prompt
from hawkxdr.investigator import service as investigator
from hawkxdr.investigator.budget import Budget, BudgetGate
from hawkxdr.investigator.context import Facts, load_facts
from hawkxdr.investigator.providers import ModelProvider
from hawkxdr.tenants.service import TenantError
from hawkxdr.workers.outcome import GiveUp, Outcome, Processed, RetryLater

log = structlog.get_logger(__name__)
CLAIM_POLL_SECONDS = 3.0
MIN_DELAY_SECONDS = 0.5
_NOT_STORED_MODEL_FAILURES = graph.MODEL_FAILURES


class InvestigationNotCompleted(Exception):
    """A step failed in a way that is not the model's fault. The worker retries the message."""


class InvestigatorProcessor:
    """Handles incident messages. Holds no per-message state."""

    def __init__(
        self,
        settings: InvestigatorWorkerSettings,
        sessions: SessionFactory,
        provider: ModelProvider,
        pseudonyms: Pseudonymizer,
        budget: Budget | None = None,
    ) -> None:
        """Build a processor for one provider."""
        self._settings = settings
        self._sessions = sessions
        self._provider = provider
        self._pseudonyms = pseudonyms
        self._budget = budget or Budget(sessions, settings)
        # A lease outlives the handler, so a slow worker keeps its claim until it is cancelled.
        self._lease = settings.worker_handler_timeout_seconds + 5

    async def __call__(self, envelope: Envelope, _delivery: Delivery) -> Outcome:
        """Investigate the incident of ``envelope`` if it is due, and say what is left to do."""
        if envelope.type not in INCIDENT_TYPES:
            return Processed()
        settings = self._settings
        org_id, incident_id = envelope.org_id, envelope.event_row_id
        if not (await self._budget.limits(org_id)).enabled:
            metrics.skipped("disabled")
            log.info("investigation_skipped", reason="disabled", org_id=str(org_id))
            return Processed()
        try:
            facts = await load_facts(self._sessions, org_id, incident_id)
        except TenantError:
            return GiveUp("incident not found")
        version = prompt.load().version
        if await investigator.find(self._sessions, facts) is not None:
            metrics.skipped("already_done")
            return Processed(new=False)
        if facts.evidence_status == "pending":
            remaining = (
                envelope.received_at
                + timedelta(seconds=settings.investigator_evidence_wait_seconds)
                - datetime.now(UTC)
            ).total_seconds()
            if remaining > 0:
                return RetryLater(
                    max(
                        MIN_DELAY_SECONDS,
                        min(settings.investigator_evidence_poll_seconds, remaining),
                    )
                )
        attempt = await claims.acquire(
            self._sessions, org_id, incident_id, version, facts.severity, self._lease
        )
        if attempt is None:
            return RetryLater(CLAIM_POLL_SECONDS)
        last = attempt >= settings.investigator_model_max_attempts
        try:
            result = await investigator.investigate(
                self._sessions,
                org_id,
                incident_id,
                self._provider,
                self._pseudonyms,
                settings,
                facts=facts,
                gate=BudgetGate(self._budget, org_id, settings.investigator_max_output_tokens),
                store_model_failure=last,
                store_unavailable=True,
            )
        except BaseException:
            await self._release(facts, version)
            raise
        if result["stored"]:
            return Processed(new=not result["reused"])
        await self._release(facts, version)
        code = result["result_code"]
        if code in _NOT_STORED_MODEL_FAILURES:
            delay = backoff_delay(
                attempt,
                settings.investigator_model_retry_base_seconds,
                settings.investigator_model_retry_max_seconds,
            )
            log.warning("investigation_model_retry", attempt=attempt, code=code)
            return RetryLater(delay)
        raise InvestigationNotCompleted(code)

    async def _release(self, facts: Facts, version: str) -> None:
        await claims.release(
            self._sessions, facts.org_id, facts.incident_id, version, facts.severity
        )
