"""Automatic case engine: criteria, attachment, duplicates, previous cases, idempotency, isolation."""

from __future__ import annotations

import threading

import pytest
from sqlalchemy import event, select

from socmation.cases.engine import CaseEngine
from socmation.cases.service import CaseService
from socmation.persistence.models import Alert, AlertAssessment, AlertGroup, Case, CaseEvaluation
from socmation.persistence.repositories import CaseRepository
from tests.m4support import Clock, assess, correlated

KEY = 'agent_id="001"|src_ip="203.0.113.9"'


def engine(db, **kwargs):
    return CaseEngine(db, clock=Clock(), **kwargs)


def cases(db):
    with db.read() as session:
        return session.execute(select(Case).order_by(Case.id)).scalars().all()


def evaluation(db, uid):
    with db.read() as session:
        return CaseRepository(session).evaluation_for(uid)


def attached(db, case_id):
    with db.read() as session:
        return {a.alert_uid for a in CaseRepository(session).alerts_of(case_id)}


def test_a_correlation_group_alone_never_becomes_a_case(db):
    uids = correlated(db, ("a", "P4", {"seconds": 1}), ("b", "P3", {"seconds": 2, "rule_id": "5715"}))
    summary = engine(db).evaluate_pending()
    assert (summary.evaluated, summary.not_qualifying, summary.cases_created) == (2, 2, 0)
    assert cases(db) == []
    with db.read() as session:
        assert session.get(AlertGroup, session.get(Alert, uids["a"]).group_id).alert_count == 2


def test_qualifying_alert_creates_case_with_group_members_and_later_alerts_attach(db):
    uids = correlated(db, ("fail", "P4", {"seconds": 1}), ("brute", "P2", {"seconds": 20, "rule_id": "5712", "rule_level": 10}))
    summary = engine(db).evaluate_pending()
    (case,) = cases(db)
    assert summary.cases_created == 1 and summary.group_members_attached == 1
    assert (case.status, case.priority, case.origin, case.correlation_key) == ("new", "P2", "automatic", KEY)
    assert case.created_by == "system:case_engine" and case.assignee_id is None and case.disposition is None
    assert attached(db, case.id) == {uids["fail"], uids["brute"]}
    assert evaluation(db, uids["fail"]).outcome == "not_qualifying"  # decision at its time is kept
    assert evaluation(db, uids["brute"]).outcome == "created_case"

    later = correlated(db, ("login", "P4", {"seconds": 40, "rule_id": "5715"}))
    engine(db).evaluate_pending()
    assert evaluation(db, later["login"]).outcome == "attached"
    assert attached(db, case.id) == {uids["fail"], uids["brute"], later["login"]}
    assert cases(db)[0].priority == "P2"  # a P4 attachment never lowers priority


def test_attachment_raises_priority(db):
    correlated(db, ("brute", "P2", {"seconds": 1, "rule_id": "5712"}))
    engine(db).evaluate_pending()
    correlated(db, ("root", "P1", {"seconds": 30, "rule_id": "5402"}))
    summary = engine(db).evaluate_pending()
    (case,) = cases(db)
    assert summary.priority_raised == 1 and case.priority == "P1"
    with db.read() as session:
        events = [e.event_type for e in CaseRepository(session).events_of(case.id)]
    assert "priority_raised" in events


def test_duplicates_are_not_attached_but_recorded(db):
    uids = correlated(db, ("brute", "P2", {"seconds": 1, "rule_id": "5712"}), ("brute2", "P2", {"seconds": 5, "rule_id": "5712"}))
    engine(db).evaluate_pending()
    (case,) = cases(db)
    dup = evaluation(db, uids["brute2"])
    assert dup.outcome == "duplicate_alert" and dup.case_id == case.id
    assert attached(db, case.id) == {uids["brute"]}


def test_alert_without_key_gets_its_own_case(db):
    no_key = {"agent_id": None, "agent_name": None, "agent_ip": None, "src_ip": None}
    correlated(db, ("x", "P1", {"seconds": 1, **no_key}), ("y", "P1", {"seconds": 1, **no_key}))
    engine(db).evaluate_pending()
    assert [c.correlation_key for c in cases(db)] == [None, None]


def test_new_case_after_resolution_links_the_previous_case(db, people):
    correlated(db, ("brute", "P2", {"seconds": 1, "rule_id": "5712"}))
    engine(db).evaluate_pending()
    (first,) = cases(db)
    service, alice = CaseService(db, clock=Clock()), people["alice"]
    service.assign(alice, first.id, alice.user_id, reason="mine")
    service.transition(alice, first.id, "investigating", reason="go")
    service.transition(alice, first.id, "resolved", reason="r", disposition="false_positive", summary="test scan")

    later = correlated(db, ("info", "P4", {"seconds": 40, "rule_id": "5715"}), ("brute3", "P2", {"seconds": 50, "rule_id": "5712", "location": "/x"}))
    engine(db).evaluate_pending()
    assert evaluation(db, later["info"]).outcome == "not_qualifying"  # resolved case is not active
    first_after, second = cases(db)
    assert first_after.status == "resolved" and second.previous_case_id == first.id and second.status == "new"
    assert later["info"] in attached(db, second.id)  # unattached group member joins the new case


def test_manually_attached_alert_is_already_attached(db, people):
    uids = correlated(db, ("a", "P2", {"seconds": 1}))
    manual = CaseService(db).create_case(people["alice"], title="manual", priority="P3", reason="seen first",
                                         correlation_key=KEY, alert_uids=(uids["a"],))
    engine(db).evaluate_pending()
    assert evaluation(db, uids["a"]).outcome == "already_attached" and evaluation(db, uids["a"]).case_id == manual.id
    assert len(cases(db)) == 1


def test_waits_for_assessment_and_correlation(db):
    uids = correlated(db, ("a", None, {"seconds": 1}))  # correlated but not assessed
    assert engine(db).evaluate_pending().evaluated == 0
    assess(db, uids["a"], "P2")
    assert engine(db).evaluate_pending().cases_created == 1


def test_uses_latest_assessment(db):
    uids = correlated(db, ("a", "P4", {"seconds": 1}))
    assess(db, uids["a"], "P1", version="q" * 64)
    engine(db).evaluate_pending()
    (case,) = cases(db)
    assert case.priority == "P1"
    with db.read() as session:
        latest = session.execute(select(AlertAssessment).where(AlertAssessment.priority == "P1")).scalar_one()
    assert evaluation(db, uids["a"]).assessment_id == latest.id


def test_threshold_is_configurable(db):
    correlated(db, ("a", "P3", {"seconds": 1}))
    assert engine(db, create_min_priority="P3").evaluate_pending().cases_created == 1


def test_engine_is_idempotent_and_never_progresses_cases(db):
    correlated(db, ("brute", "P1", {"seconds": 1, "rule_id": "5712"}))
    first = engine(db).evaluate_pending()
    second = engine(db).evaluate_pending()
    assert first.evaluated == 1 and second.evaluated == 0
    assert all(c.status == "new" and c.assignee_id is None for c in cases(db))


def test_concurrent_engines_do_not_duplicate_cases(db):
    specs = [(f"d{n}", "P2", {"seconds": n, "rule_id": str(6000 + n)}) for n in range(12)]
    correlated(db, *specs)
    summaries = []
    threads = [threading.Thread(target=lambda: summaries.append(CaseEngine(db, batch_size=3).evaluate_pending())) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(s.evaluated for s in summaries) == 12
    (case,) = cases(db)
    assert case.alert_count == 12
    with db.read() as session:
        assert len(session.execute(select(CaseEvaluation)).scalars().all()) == 12


def test_failed_batch_rolls_back(db, monkeypatch):
    correlated(db, *[(f"d{n}", "P2", {"seconds": n, "agent_id": f"a{n}"}) for n in range(4)])
    original = CaseRepository.add_evaluation
    calls = {"n": 0}

    def failing(self, row):
        calls["n"] += 1
        original(self, row)
        if calls["n"] == 3:
            raise RuntimeError("injected")

    monkeypatch.setattr(CaseRepository, "add_evaluation", failing)
    with pytest.raises(RuntimeError):
        CaseEngine(db, batch_size=2).evaluate_pending()
    assert len(cases(db)) == 2
    monkeypatch.undo()
    CaseEngine(db, batch_size=2).evaluate_pending()
    assert len(cases(db)) == 4 and all(c.alert_count == 1 for c in cases(db))


def test_engine_does_not_read_labels_or_change_alerts_and_assessments(db):
    correlated(db, ("a", "P2", {"seconds": 1}), ("b", "P4", {"seconds": 2, "rule_id": "5715"}))

    def snapshot():
        with db.read() as session:
            alerts = [{c: getattr(a, c) for c in a.__table__.columns.keys()} for a in session.execute(select(Alert)).scalars()]
            assessments = [{c: getattr(a, c) for c in a.__table__.columns.keys()} for a in session.execute(select(AlertAssessment)).scalars()]
        return alerts, assessments

    before = snapshot()
    statements = []
    listener = lambda conn, cursor, statement, *args: statements.append(statement)  # noqa: E731
    event.listen(db.engine, "before_cursor_execute", listener)
    try:
        engine(db).evaluate_pending()
    finally:
        event.remove(db.engine, "before_cursor_execute", listener)
    assert snapshot() == before
    assert not [s for s in statements if "alert_dataset_labels" in s or "UPDATE alerts" in s]
