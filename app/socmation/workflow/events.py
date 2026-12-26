"""Domain-event outbox. Events are written in the same transaction as the change that caused them."""

from __future__ import annotations

import json
from datetime import datetime

from socmation.persistence.models import DomainEvent

CASE_CREATED = "case.created"
CASE_ESCALATED = "case.escalated"
CASE_ALERT_ATTACHED = "case.alert_attached"
APPROVAL_REQUESTED = "approval.requested"
APPROVAL_DECIDED = "approval.decided"


def emit(session, event_type: str, case_id: int | None, payload: dict, at: datetime) -> DomainEvent:
    event = DomainEvent(
        event_type=event_type, case_id=case_id, payload_json=json.dumps(payload, sort_keys=True, default=str), created_at=at,
    )
    session.add(event)
    session.flush()
    return event
