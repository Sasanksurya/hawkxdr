"""Outbox topics the relay publishes, and the message types that are not event types."""

EVENTS_TOPIC = "events.received"
GUARD_TOPIC = "guard.decisions"
INCIDENTS_TOPIC = "incidents.events"
GATEWAY_TOPIC = "gateway.events"
TOPICS = frozenset({EVENTS_TOPIC, GUARD_TOPIC, INCIDENTS_TOPIC, GATEWAY_TOPIC})

GUARD_DECISION_TYPE = "guard.decision"
"""Envelope ``type`` of a guard decision: ``event_row_id`` is then the decision ID."""
GATEWAY_DENIAL_TYPE = "gateway.denial"
"""Envelope ``type`` of a denied gateway call: ``event_row_id`` is then the event ID."""
INCIDENT_OPENED_TYPE = "incident.opened"
INCIDENT_ESCALATED_TYPE = "incident.escalated"
INCIDENT_TYPES = frozenset({INCIDENT_OPENED_TYPE, INCIDENT_ESCALATED_TYPE})
"""Envelope ``type`` of an incident change: ``event_row_id`` is then the incident ID."""
