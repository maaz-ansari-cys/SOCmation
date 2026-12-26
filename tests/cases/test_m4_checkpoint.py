"""Checkpoint M4 (task 21): alerts -> correlation -> real-model assessment -> automatic case -> lifecycle -> audit."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest
from sqlalchemy import select

from socmation.audit.writer import stored_events, verify_chain
from socmation.cases.engine import CaseEngine
from socmation.cases.service import CaseService
from socmation.config.settings import CorrelationConfig, PriorityConfig
from socmation.persistence.models import AlertAssessment, Case
from socmation.persistence.repositories import CaseRepository
from socmation.processing.assessment import AlertAssessmentService
from socmation.processing.correlation_service import AlertCorrelationService
from tests.conftest import PROJECT_ROOT
from tests.dbsupport import make_database
from tests.m3support import insert, wazuh_alert
from tests.m4support import Clock, assess, users

pytestmark = pytest.mark.real_models


def test_end_to_end_case_flow_with_real_models(db, people, real_registry):
    alice, lead = people["alice"], people["lead"]
    uids = insert(
        db,
        wazuh_alert("fail", seconds=10),
        wazuh_alert("brute", seconds=20, rule_id="5712", rule_level=10, rule_description="sshd: brute force"),
        wazuh_alert("login", seconds=30, rule_id="5715", rule_level=3, rule_description="sshd: authentication success"),
    )
    AlertCorrelationService(db, CorrelationConfig()).process_pending()
    AlertAssessmentService(db, real_registry, PriorityConfig()).assess_pending()
    with db.read() as session:
        priorities = {
            doc: session.execute(select(AlertAssessment.priority).where(AlertAssessment.alert_uid == uid)).scalar_one()
            for doc, uid in uids.items()
        }
    assert priorities == {"fail": "P4", "brute": "P2", "login": "P4"}

    summary = CaseEngine(db, clock=Clock()).evaluate_pending()
    assert (summary.cases_created, summary.group_members_attached, summary.attached, summary.not_qualifying) == (1, 2, 0, 1)
    with db.read() as session:
        (case,) = session.execute(select(Case)).scalars().all()
        attached = {a.alert_uid for a in CaseRepository(session).alerts_of(case.id)}
        groups = CaseRepository(session).groups_of(case.id)
    assert attached == set(uids.values()) and len(groups) == 1
    assert (case.status, case.priority, case.origin) == ("new", "P2", "automatic")

    service = CaseService(db, clock=Clock())
    service.assign(lead, case.id, alice.user_id, reason="triage rota")
    service.transition(alice, case.id, "investigating", reason="reviewing auth logs")
    service.transition(alice, case.id, "escalated", reason="possible account takeover", escalation_target="L2 on-call")
    service.transition(lead, case.id, "investigating", reason="confirm login source with owner")
    service.transition(alice, case.id, "resolved", reason="confirmed", disposition="true_positive",
                       summary="Brute force followed by successful login from 203.0.113.9")
    service.transition(lead, case.id, "closed", reason="reviewed and closed")

    with db.read() as session:
        repo = CaseRepository(session)
        final = repo.get(case.id)
        transitions = [(t.from_status, t.to_status, t.actor) for t in repo.transitions_of(case.id)]
        chain = verify_chain(session)
        actions = [(e["action"], e["actor"], e["outcome"]) for e in stored_events(session) if e["target_type"] == "case"]
    assert (final.status, final.disposition) == ("closed", "true_positive")
    assert transitions == [
        (None, "new", "system:case_engine"), ("new", "open", "user:lead"), ("open", "investigating", "user:alice"),
        ("investigating", "escalated", "user:alice"), ("escalated", "investigating", "user:lead"),
        ("investigating", "resolved", "user:alice"), ("resolved", "closed", "user:lead"),
    ]
    assert chain.valid
    assert actions[0] == ("case.create", "system:case_engine", "success")
    assert sum(1 for a in actions if a[0] == "case.attach_alert") == 3
    assert sum(1 for a in actions if a[0] == "case.transition") == 6


def test_cases_cli(tmp_path):
    db_path = tmp_path / "cli.db"
    database = make_database(db_path)
    uids = insert(database, wazuh_alert("a", seconds=1), wazuh_alert("b", seconds=2, rule_id="5712"))
    AlertCorrelationService(database, CorrelationConfig()).process_pending()
    assess(database, uids["a"], "P4")
    assess(database, uids["b"], "P1")
    database.dispose()
    command = [sys.executable, "-m", "socmation.cases.cases_cli", "--database", str(db_path)]
    first = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "cases created     1" in first.stdout and "group members     1" in first.stdout
    second = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert "evaluated         0" in second.stdout
