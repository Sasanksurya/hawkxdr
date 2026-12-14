"""Outbox topics the relay publishes, and the message types that are not event types."""

EVENTS_TOPIC = "events.received"
GUARD_TOPIC = "guard.decisions"
TOPICS = frozenset({EVENTS_TOPIC, GUARD_TOPIC})

GUARD_DECISION_TYPE = "guard.decision"
"""Envelope ``type`` of a guard decision: ``event_row_id`` is then the decision ID."""
