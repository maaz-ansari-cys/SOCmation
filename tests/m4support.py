"""Helpers for M4 tests: users, synthetic assessments and correlated alerts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from socmation.auth.principal import Principal
from socmation.auth.users import UserService
from socmation.config.settings import CorrelationConfig
from socmation.persistence.models import AlertAssessment
from socmation.processing.correlation_service import AlertCorrelationService
from tests.m3support import insert, wazuh_alert

NOW = datetime(2026, 12, 11, 14, 0, tzinfo=timezone.utc)
PASSWORD = "correct horse battery"


class Clock:
    def __init__(self, start: datetime = NOW) -> None:
        self.now = start

    def __call__(self) -> datetime:
        self.now += timedelta(milliseconds=1)
        return self.now


def users(db) -> dict[str, Principal]:
    """admin, lead, l1 (alice) and a second l1 (bob)."""
    service = UserService(db, clock=Clock())
    admin = service.bootstrap_admin("admin", PASSWORD)
    out = {"admin": admin}
    for name, role in (("lead", "lead"), ("alice", "l1"), ("bob", "l1")):
        user_id = service.create_user(admin, name, PASSWORD, role)
        out[name] = Principal(name, role, user_id)
    return out


def assess(db, uid: str, priority: str, *, version: str = "p" * 64) -> None:
    """A minimal (not-scoreable) assessment row; enough for the case engine, no models needed."""
    with db.write() as session:
        session.add(AlertAssessment(
            alert_uid=uid, model_set_id="m" * 64, priority_config_version=version, assessed_at=NOW,
            scoring_status="not_scoreable", not_scoreable_reasons_json="[]", primary_model="logistic_regression",
            wazuh_severity=5, priority=priority, priority_points=0.0, priority_breakdown_json="{}", queue="triage_review",
        ))


def correlated(db, *specs: tuple[str, str, dict]) -> dict[str, str]:
    """Insert alerts (doc_id, priority, fields), run M3 correlation, and assess each with its priority."""
    records = [wazuh_alert(doc, **fields) for doc, _, fields in specs]
    uids = insert(db, *records)
    AlertCorrelationService(db, CorrelationConfig()).process_pending()
    for doc, priority, _ in specs:
        if priority is not None:
            assess(db, uids[doc], priority)
    return uids
