"""Run one investigation and store its result. Safe to repeat: one result per key.

The key is the organization, the incident, the prompt version and the incident's severity when
it was investigated. Running again with the same key calls no model and changes nothing; an
incident that has since become more serious gets a new result, and the old one stays.

Nothing here logs, traces or raises with evidence, report text, a model's words or an ID value
from the evidence.
"""

from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Investigation
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import InvestigatorSettings
from hawkxdr.investigator import graph, metrics, prompt
from hawkxdr.investigator.context import Facts, load_facts
from hawkxdr.investigator.providers import ModelProvider
from hawkxdr.tenants.service import TenantError

REPORT_NOTICE = (
    "AI-generated and untrusted. Escape it before showing it, label it as AI-generated, and "
    "never use it as a command or a target."
)
log = structlog.get_logger(__name__)


def _view(row: Investigation, *, reused: bool) -> dict[str, Any]:
    return {
        "investigation_id": str(row.id),
        "incident_id": str(row.incident_id),
        "stored": True,
        "reused": reused,
        "status": row.status,
        "result_code": row.result_code,
        "recommended_action": row.recommended_action,
        "model_action": row.model_action,
        "target": row.target,
        "needs_human_target": row.needs_human_target,
        "incident_severity": row.incident_severity,
        "incident_item_count": row.incident_item_count,
        "model": f"{row.model_name}/{row.model_version}",
        "prompt_version": row.prompt_version,
        "prompt_sha256": row.prompt_sha256,
        "input_tokens": row.input_tokens,
        "output_tokens": row.output_tokens,
        "created_at": row.created_at.isoformat(),
        "report_notice": REPORT_NOTICE,
        "report": row.report,
    }


async def _existing(
    factory: SessionFactory, org_id: UUID, incident_id: UUID, version: str, severity: str
) -> Investigation | None:
    async with tenant_session(factory, org_id) as session:
        row = await session.scalar(
            select(Investigation).where(
                Investigation.incident_id == incident_id,
                Investigation.prompt_version == version,
                Investigation.incident_severity == severity,
            )
        )
        if row is not None:
            session.expunge(row)
        return row


async def find(factory: SessionFactory, facts: Facts) -> dict[str, Any] | None:
    """Return the stored result for this incident, prompt version and severity, if any."""
    row = await _existing(
        factory, facts.org_id, facts.incident_id, prompt.load().version, facts.severity
    )
    return None if row is None else _view(row, reused=True)


async def investigate(
    factory: SessionFactory,
    org_id: UUID,
    incident_id: UUID,
    provider: ModelProvider,
    pseudonyms: Pseudonymizer,
    settings: InvestigatorSettings | None = None,
    *,
    facts: Facts | None = None,
    gate: graph.Gate | None = None,
    store_model_failure: bool = False,
    store_unavailable: bool = False,
) -> dict[str, Any]:
    """Investigate an incident and return the stored result.

    Raises ``TenantError`` if the incident does not exist. Any other failure is a result that
    recommends ``escalate_to_human``; one that a later run may fix is returned but not stored,
    unless the caller says that the retries are used up (``store_model_failure``) or that the
    wait for evidence is over (``store_unavailable``). ``gate`` is asked before the model call.
    """
    settings = settings or InvestigatorSettings()
    current = prompt.load()
    with tracing.tracer().start_as_current_span(
        "investigator.run",
        attributes={"hawkxdr.org_id": str(org_id), "hawkxdr.incident_id": str(incident_id)},
    ) as span:
        facts = facts or await load_facts(factory, org_id, incident_id)
        found = await _existing(factory, org_id, incident_id, current.version, facts.severity)
        if found is not None:
            span.set_attribute("hawkxdr.investigator.result_code", "reused")
            return _view(found, reused=True)
        outcome = await graph.run(
            graph.Dependencies(
                factory,
                provider,
                current,
                pseudonyms,
                settings.investigator_max_context_bytes,
                settings.investigator_model_timeout_seconds,
                gate,
                store_model_failure,
                store_unavailable,
            ),
            facts,
        )
        span.set_attribute("hawkxdr.investigator.result_code", outcome.code)
        span.set_attribute("hawkxdr.investigator.action", outcome.action.value)
        span.set_attribute("hawkxdr.investigator.input_tokens", outcome.input_tokens)
        span.set_attribute("hawkxdr.investigator.output_tokens", outcome.output_tokens)
        span.set_attribute("hawkxdr.investigator.provider", provider.name)
        span.set_attribute("hawkxdr.investigator.model", provider.version)
        span.set_attribute("hawkxdr.investigator.budget", outcome.budget)
        metrics.record(provider.name, outcome)
        log.info(
            "investigation_finished",
            org_id=str(org_id),
            incident_id=str(incident_id),
            result_code=outcome.code,
            action=outcome.action.value,
            provider=provider.name,
            budget=outcome.budget,
        )
        if not outcome.persist:
            return {
                "incident_id": str(incident_id),
                "stored": False,
                "reused": False,
                "status": "not_stored",
                "result_code": outcome.code,
                "recommended_action": outcome.action.value,
                "target": None,
                "needs_human_target": False,
                "incident_severity": facts.severity,
                "model": f"{provider.name}/{provider.version}",
                "prompt_version": current.version,
                "input_tokens": outcome.input_tokens,
                "output_tokens": outcome.output_tokens,
                "budget": outcome.budget,
                "report": None,
            }
        values = {
            "org_id": org_id,
            "incident_id": incident_id,
            "prompt_version": current.version,
            "prompt_sha256": current.sha256,
            "model_name": provider.name[:100],
            "model_version": provider.version[:100],
            "incident_severity": facts.severity,
            "incident_item_count": facts.item_count,
            "report": outcome.report.model_dump(mode="json") if outcome.report else None,
            "model_action": outcome.model_action.value if outcome.model_action else None,
            "recommended_action": outcome.action.value,
            "target": outcome.target.as_json() if outcome.target else None,
            "needs_human_target": outcome.needs_human_target,
            "status": "completed" if outcome.report else "rejected",
            "result_code": outcome.code,
            "input_tokens": outcome.input_tokens,
            "output_tokens": outcome.output_tokens,
        }
        async with tenant_session(factory, org_id) as session:
            inserted = await session.scalar(
                insert(Investigation)
                .values(**values)
                .on_conflict_do_nothing(constraint="uq_investigations_key")
                .returning(Investigation.id)
            )
        # A run that lost a race: show the one that won.
        winner = await _existing(factory, org_id, incident_id, current.version, facts.severity)
        if winner is None:
            raise TenantError("investigation could not be stored")
        return _view(winner, reused=inserted is None)


async def show(factory: SessionFactory, org_id: UUID, incident_id: UUID) -> list[dict[str, Any]]:
    """Return the stored results of an incident, newest first."""
    async with tenant_session(factory, org_id) as session:
        rows = await session.scalars(
            select(Investigation)
            .where(Investigation.incident_id == incident_id)
            .order_by(Investigation.created_at.desc(), Investigation.id)
        )
        return [_view(row, reused=False) for row in rows]
