"""M4 review: group attachment integrity, attachment scope, reopen/creation races, previous-case chains."""

from __future__ import annotations

import threading

import pytest
from sqlalchemy import func, select

from socmation.audit.writer import verify_chain
from socmation.cases.engine import CaseEngine
from socmation.cases.lifecycle import TransitionRejected
from socmation.cases.service import CaseError, CaseService
from socmation.persistence.models import AuditEvent, Case, CaseAlert, CaseEvaluation
from socmation.persistence.repositories import CaseRepository
from tests.m4support import Clock, correlated

KEY = 'agent_id="001"|src_ip="203.0.113.9"'


def cases(db):
    with db.read() as session:
        return session.execute(select(Case).order_by(Case.id)).scalars().all()


def members(db, case_id):
    with db.read() as session:
        return {a.alert_uid for a in CaseRepository(session).alerts_of(case_id)}


def assert_membership_consistent(db):
    """Every case's alert_count equals its case_alerts rows; no alert is in two cases."""
    with db.read() as session:
        counts = dict(session.execute(select(CaseAlert.case_id, func.count()).group_by(CaseAlert.case_id)).all())
        for case in session.execute(select(Case)).scalars():
            assert case.alert_count == counts.get(case.id, 0), case.id
        total = session.execute(select(func.count()).select_from(CaseAlert)).scalar_one()
        distinct = session.execute(select(func.count(func.distinct(CaseAlert.alert_uid)))).scalar_one()
        assert total == distinct


def resolve(service, actor, case_id):
    service.assign(actor, case_id, actor.user_id, reason="mine")
    service.transition(actor, case_id, "investigating", reason="go")
    service.transition(actor, case_id, "resolved", reason="done", disposition="false_positive", summary="s")


# ----------------------------------------------------------------------------- 1. group attachment


def test_group_member_already_in_another_case_is_not_reassigned(db, people):
    uids = correlated(db, ("fail", "P4", {"seconds": 1}), ("scan", "P4", {"seconds": 2, "rule_id": "5715"}))
    other = CaseService(db).create_case(people["alice"], title="manual", priority="P3", reason="looked first",
                                        correlation_key="unrelated-key", alert_uids=(uids["scan"],))
    engine = CaseEngine(db, clock=Clock())
    engine.evaluate_pending()
    later = correlated(db, ("brute", "P2", {"seconds": 3, "rule_id": "5712"}))
    summary = engine.evaluate_pending()
    auto = next(c for c in cases(db) if c.origin == "automatic")
    assert summary.cases_created == 1 and summary.group_members_attached == 1
    assert members(db, auto.id) == {uids["fail"], later["brute"]}
    assert members(db, other.id) == {uids["scan"]}  # not stolen
    assert_membership_consistent(db)


def test_duplicates_are_not_attached_with_the_group(db):
    uids = correlated(
        db,
        ("fail", "P4", {"seconds": 1}),
        ("fail_dup", "P4", {"seconds": 2}),  # same fingerprint and window as "fail"
        ("brute", "P2", {"seconds": 3, "rule_id": "5712"}),
    )
    CaseEngine(db, clock=Clock()).evaluate_pending()
    (case,) = cases(db)
    assert members(db, case.id) == {uids["fail"], uids["brute"]}  # the duplicate is represented by "fail"
    with db.read() as session:
        dup = CaseRepository(session).evaluation_for(uids["fail_dup"])
    # Evaluated at t=2, before the case existed (t=3): the record states the original's case at that moment.
    assert dup.outcome == "duplicate_alert" and dup.case_id is None
    assert_membership_consistent(db)


def test_group_attachment_only_uses_the_alerts_own_group_and_key(db):
    uids = correlated(
        db,
        ("other_agent", "P4", {"seconds": 1, "agent_id": "002", "agent_name": "web-02"}),  # different key, same window
        ("earlier_window", "P4", {"seconds": -3600}),  # same key, previous hour: a different group
        ("brute", "P2", {"seconds": 5, "rule_id": "5712"}),
    )
    CaseEngine(db, clock=Clock()).evaluate_pending()
    (case,) = cases(db)
    assert case.correlation_key == KEY
    # The earlier-window alert was evaluated (not qualifying) before the case existed and is not retro-attached.
    assert members(db, case.id) == {uids["brute"]}
    with db.read() as session:
        repo = CaseRepository(session)
        assert repo.evaluation_for(uids["earlier_window"]).outcome == "not_qualifying"
        assert repo.evaluation_for(uids["other_agent"]).outcome == "not_qualifying"


def test_group_attachment_is_atomic(db, monkeypatch):
    correlated(db, ("a", "P4", {"seconds": 1}), ("b", "P4", {"seconds": 2, "rule_id": "5715"}),
               ("brute", "P2", {"seconds": 3, "rule_id": "5712"}))
    with db.read() as session:
        audit_before = session.execute(select(func.count()).select_from(AuditEvent)).scalar_one()
    original = CaseService.attach
    calls = {"n": 0}

    def failing(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 3:  # qualifying alert, first member, then fail on the second member
            raise RuntimeError("injected during group attachment")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(CaseService, "attach", failing)
    with pytest.raises(RuntimeError):
        CaseEngine(db, clock=Clock()).evaluate_pending()
    with db.read() as session:
        assert cases(db) == []
        assert session.execute(select(func.count()).select_from(CaseAlert)).scalar_one() == 0
        assert session.execute(select(func.count()).select_from(CaseEvaluation)).scalar_one() == 0
        assert session.execute(select(func.count()).select_from(AuditEvent)).scalar_one() == audit_before
    monkeypatch.undo()
    CaseEngine(db, clock=Clock()).evaluate_pending()
    (case,) = cases(db)
    assert case.alert_count == 3
    assert_membership_consistent(db)


# ----------------------------------------------------------------------------- 2. attachment scope (no merge window)


def test_active_case_attaches_later_same_key_alerts_and_stops_after_resolution(db, people):
    correlated(db, ("brute", "P2", {"seconds": 1, "rule_id": "5712"}))
    engine = CaseEngine(db, clock=Clock())
    engine.evaluate_pending()
    (case,) = cases(db)
    day_later = correlated(db, ("next_day", "P4", {"seconds": 86_400, "rule_id": "5715"}))
    other_key = correlated(db, ("unrelated", "P4", {"seconds": 86_401, "agent_id": "777", "agent_name": "x"}))
    engine.evaluate_pending()
    assert day_later["next_day"] in members(db, case.id)  # same key, still active: attached regardless of age
    assert other_key["unrelated"] not in members(db, case.id)  # different key: never attached

    resolve(CaseService(db, clock=Clock()), people["alice"], case.id)
    after = correlated(db, ("after_resolution", "P4", {"seconds": 90_000, "rule_id": "5716"}))
    engine.evaluate_pending()
    assert after["after_resolution"] not in members(db, case.id)
    with db.read() as session:
        assert CaseRepository(session).evaluation_for(after["after_resolution"]).outcome == "not_qualifying"


def test_alerts_without_a_key_never_join_an_existing_case(db):
    no_key = {"agent_id": None, "agent_name": None, "agent_ip": None, "src_ip": None}
    correlated(db, ("brute", "P2", {"seconds": 1, "rule_id": "5712"}))
    CaseEngine(db).evaluate_pending()
    (case,) = cases(db)
    loose = correlated(db, ("loose", "P4", {"seconds": 2, **no_key}))
    CaseEngine(db).evaluate_pending()
    assert loose["loose"] not in members(db, case.id)


# ----------------------------------------------------------------------------- 3. reopening and concurrency


def test_closed_case_cannot_be_reopened(db, people):
    service, alice, lead = CaseService(db), people["alice"], people["lead"]
    case = service.create_case(alice, title="t", priority="P3", reason="r", correlation_key=KEY)
    resolve(service, alice, case.id)
    service.transition(lead, case.id, "closed", reason="reviewed")
    for target in ("investigating", "open", "new", "resolved"):
        with pytest.raises(TransitionRejected):
            service.transition(lead, case.id, target, reason="reopen?", disposition="false_positive", summary="s")


def test_previous_case_chain_across_closure_and_resolution(db, people):
    service, alice, lead = CaseService(db), people["alice"], people["lead"]
    first = service.create_case(alice, title="1", priority="P3", reason="r", correlation_key=KEY)
    resolve(service, alice, first.id)
    service.transition(lead, first.id, "closed", reason="reviewed")
    second = service.create_case(alice, title="2", priority="P3", reason="r", correlation_key=KEY)
    resolve(service, alice, second.id)
    correlated(db, ("brute", "P2", {"seconds": 1, "rule_id": "5712"}))
    CaseEngine(db).evaluate_pending()
    by_id = {c.id: c for c in cases(db)}
    third = next(c for c in by_id.values() if c.origin == "automatic")
    assert by_id[second.id].previous_case_id == first.id
    assert third.previous_case_id == second.id
    with pytest.raises(CaseError) as info:  # the older resolved case cannot come back while the third is active
        service.transition(alice, second.id, "investigating", reason="reopen")
    assert info.value.code == "active_case_exists"


@pytest.mark.parametrize("round_", range(4))
def test_concurrent_reopen_and_creation_keep_one_active_case(db, people, round_):
    service, alice = CaseService(db), people["alice"]
    key = f"race-{round_}"
    resolved = service.create_case(alice, title="old", priority="P3", reason="r", correlation_key=key)
    resolve(service, alice, resolved.id)
    outcomes, barrier = [], threading.Barrier(4)

    def reopen():
        barrier.wait()
        try:
            CaseService(db).transition(alice, resolved.id, "investigating", reason="reopen")
            outcomes.append("reopened")
        except (CaseError, TransitionRejected) as error:
            outcomes.append(error.code)
        except Exception as error:  # anything else is a defect; record it so the assertion shows it
            outcomes.append(f"unexpected:{type(error).__name__}:{error}")

    def create():
        barrier.wait()
        try:
            CaseService(db).create_case(alice, title="new", priority="P2", reason="r", correlation_key=key)
            outcomes.append("created")
        except (CaseError, TransitionRejected) as error:
            outcomes.append(error.code)
        except Exception as error:
            outcomes.append(f"unexpected:{type(error).__name__}:{error}")

    threads = [threading.Thread(target=reopen), threading.Thread(target=create),
               threading.Thread(target=create), threading.Thread(target=reopen)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with db.read() as session:
        active = session.execute(
            select(Case).where(Case.correlation_key == key, Case.status.in_(["new", "open", "investigating", "escalated"]))
        ).scalars().all()
        assert verify_chain(session).valid
    assert len(active) == 1
    assert len(outcomes) == 4 and not [o for o in outcomes if o.startswith("unexpected")], outcomes
    successes = [o for o in outcomes if o in ("reopened", "created")]
    assert len(successes) == 1
    assert sorted(o for o in outcomes if o not in ("reopened", "created")) in (
        ["active_case_exists"] * 3,
        # a second reopen of the already-reopened case is a lifecycle rejection (investigating -> investigating)
        sorted(["active_case_exists", "active_case_exists", "not_permitted"]),
    )
    if successes == ["created"]:
        new_case = active[0]
        assert new_case.previous_case_id == resolved.id
