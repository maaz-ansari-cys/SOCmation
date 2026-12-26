"""Case Service Layer: lifecycle walk, history, roles, priority, attachment, merge, conflicts, concurrency."""

from __future__ import annotations

import json
import threading

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from socmation.audit.writer import verify_chain
from socmation.auth.principal import SYSTEM, AuthorizationError
from socmation.cases.lifecycle import TransitionRejected
from socmation.cases.service import CaseError, CaseService, ConcurrentModification
from socmation.persistence.models import AuditEvent, Case
from socmation.persistence.repositories import CaseRepository
from tests.m3support import insert, wazuh_alert
from tests.m4support import Clock

KEY = 'agent_id="001"|src_ip="203.0.113.9"'


@pytest.fixture()
def svc(db):
    return CaseService(db, clock=Clock())


def history(db, case_id):
    with db.read() as session:
        repo = CaseRepository(session)
        return repo.get(case_id), repo.transitions_of(case_id), repo.events_of(case_id), repo.alerts_of(case_id)


def audits(db, action=None):
    with db.read() as session:
        rows = session.execute(select(AuditEvent).order_by(AuditEvent.id)).scalars().all()
    return [r for r in rows if action is None or r.action == action]


def make_case(svc, actor, key=KEY, priority="P3", alerts=()):
    return svc.create_case(actor, title="Suspicious SSH", priority=priority, reason="manual triage",
                           correlation_key=key, alert_uids=tuple(alerts))


# ----------------------------------------------------------------------------- lifecycle walk


def test_full_lifecycle_walk_records_history_and_audit(db, svc, people):
    alice, lead = people["alice"], people["lead"]
    case = make_case(svc, alice)
    assert (case.status, case.version) == ("new", 1)
    svc.assign(alice, case.id, alice.user_id, reason="taking it")
    svc.transition(alice, case.id, "investigating", reason="starting analysis")
    svc.transition(alice, case.id, "escalated", reason="needs L2", escalation_target="L2 on-call")
    svc.transition(lead, case.id, "investigating", reason="returned with guidance")
    svc.transition(alice, case.id, "resolved", reason="done", disposition="false_positive", summary="Scanner traffic")
    svc.transition(alice, case.id, "investigating", reason="new information")
    svc.transition(alice, case.id, "resolved", reason="done again", disposition="true_positive", summary="Confirmed")
    final = svc.transition(lead, case.id, "closed", reason="reviewed")

    stored, transitions, events, _ = history(db, case.id)
    assert final.status == stored.status == "closed" and stored.disposition == "true_positive"
    assert stored.summary == "Confirmed" and stored.escalation_target == "L2 on-call"
    assert [(t.from_status, t.to_status) for t in transitions] == [
        (None, "new"), ("new", "open"), ("open", "investigating"), ("investigating", "escalated"),
        ("escalated", "investigating"), ("investigating", "resolved"), ("resolved", "investigating"),
        ("investigating", "resolved"), ("resolved", "closed"),
    ]
    assert all(t.actor.startswith("user:") and t.reason and t.created_at for t in transitions)
    assert transitions[3].actor == "user:alice" and transitions[4].actor == "user:lead"
    assert [e.event_type for e in events][:2] == ["created", "assigned"]
    assert len([a for a in audits(db, "case.transition") if a.outcome == "success"]) == 8
    assert stored.version == final.version
    with db.read() as session:
        assert verify_chain(session).valid


def test_reopen_clears_the_previous_decision(db, svc, people):
    alice = people["alice"]
    case = make_case(svc, alice)
    svc.assign(alice, case.id, alice.user_id, reason="mine")
    svc.transition(alice, case.id, "investigating", reason="go")
    svc.transition(alice, case.id, "resolved", reason="r", disposition="false_positive", summary="s")
    svc.transition(alice, case.id, "investigating", reason="reopen")
    stored, transitions, _, _ = history(db, case.id)
    assert stored.disposition is None and stored.summary is None
    assert json.loads(transitions[3].detail_json) == {"disposition": "false_positive", "summary": "s"}  # kept in history


@pytest.mark.parametrize("target, kwargs, code", [
    ("closed", {}, "not_permitted"),
    ("resolved", {"disposition": "false_positive", "summary": "s"}, "not_permitted"),
    ("investigating", {}, "not_permitted"),
])
def test_illegal_transitions_are_rejected_audited_and_change_nothing(db, svc, people, target, kwargs, code):
    alice = people["alice"]
    case = make_case(svc, alice)
    svc.assign(alice, case.id, alice.user_id, reason="mine")
    if target == "investigating":
        svc.transition(alice, case.id, "investigating", reason="go")
    before, transitions_before, _, _ = history(db, case.id)
    with pytest.raises(TransitionRejected) as info:
        svc.transition(alice, case.id, target if target != "investigating" else "open", reason="try", **kwargs)
    after, transitions_after, _, _ = history(db, case.id)
    assert info.value.code == code
    assert (after.status, after.version) == (before.status, before.version)
    assert len(transitions_after) == len(transitions_before)
    assert audits(db, "case.transition")[-1].outcome == "rejected"


def test_role_rules_on_transitions(db, svc, people):
    alice, lead = people["alice"], people["lead"]
    case = make_case(svc, alice)
    svc.assign(alice, case.id, alice.user_id, reason="mine")
    svc.transition(alice, case.id, "investigating", reason="go")
    svc.transition(alice, case.id, "escalated", reason="L2", escalation_target="L2")
    with pytest.raises(TransitionRejected, match="role 'l1'"):
        svc.transition(alice, case.id, "resolved", reason="r", disposition="false_positive", summary="s")
    svc.transition(lead, case.id, "resolved", reason="r", disposition="false_positive", summary="s")
    with pytest.raises(TransitionRejected):
        svc.transition(alice, case.id, "closed", reason="close")
    with pytest.raises(TransitionRejected):
        svc.transition(SYSTEM, case.id, "closed", reason="auto")
    assert svc.transition(lead, case.id, "closed", reason="ok").status == "closed"


def test_guards_escalation_and_resolution(db, svc, people):
    alice = people["alice"]
    case = make_case(svc, alice)
    svc.assign(alice, case.id, alice.user_id, reason="mine")
    svc.transition(alice, case.id, "investigating", reason="go")
    with pytest.raises(TransitionRejected, match="target"):
        svc.transition(alice, case.id, "escalated", reason="L2")
    with pytest.raises(TransitionRejected, match="summary"):
        svc.transition(alice, case.id, "resolved", reason="r", disposition="false_positive")
    with pytest.raises(TransitionRejected, match="reason"):
        svc.transition(alice, case.id, "resolved", reason=" ", disposition="false_positive", summary="s")


def test_database_constraints_back_the_guards(db, svc, people):
    case = make_case(svc, people["alice"])
    for statement in (
        f"UPDATE cases SET status = 'resolved' WHERE id = {case.id}",
        f"UPDATE cases SET status = 'escalated' WHERE id = {case.id}",
        f"UPDATE cases SET priority = 'P0' WHERE id = {case.id}",
        f"DELETE FROM cases WHERE id = {case.id}",
        f"UPDATE case_transitions SET reason = 'x' WHERE case_id = {case.id}",
        f"DELETE FROM case_events WHERE case_id = {case.id}",
    ):
        with pytest.raises(IntegrityError):
            with db.write() as session:
                session.execute(text(statement))


# ----------------------------------------------------------------------------- assignment and priority


def test_assignment_rules(db, svc, people):
    alice, bob, lead = people["alice"], people["bob"], people["lead"]
    case = make_case(svc, alice)
    with pytest.raises(AuthorizationError):
        svc.assign(alice, case.id, bob.user_id, reason="you take it")
    assert audits(db, "case.assign")[-1].outcome == "denied"
    view = svc.assign(lead, case.id, bob.user_id, reason="workload")
    assert view.status == "open"  # assigning a New case opens it
    stored, transitions, events, _ = history(db, case.id)
    assert stored.assignee_id == bob.user_id and transitions[-1].to_status == "open"
    svc.assign(lead, case.id, alice.user_id, reason="handover")
    assert history(db, case.id)[0].status == "open"


def test_assignee_must_be_an_active_user(db, svc, people):
    from socmation.auth.users import UserService

    UserService(db).set_active(people["admin"], people["bob"].user_id, False)
    case = make_case(svc, people["alice"])
    with pytest.raises(CaseError, match="disabled"):
        svc.assign(people["lead"], case.id, people["bob"].user_id, reason="x")
    with pytest.raises(CaseError):
        svc.assign(people["lead"], case.id, 9999, reason="x")


def test_priority_rules(db, svc, people):
    alice, lead = people["alice"], people["lead"]
    case = make_case(svc, alice, priority="P3")
    assert svc.set_priority(alice, case.id, "P2", reason="spreading").priority == "P2"
    with pytest.raises(AuthorizationError):
        svc.set_priority(alice, case.id, "P4", reason="calmer")
    assert svc.set_priority(lead, case.id, "P4", reason="confirmed low impact").priority == "P4"
    with pytest.raises(CaseError, match="reason"):
        svc.set_priority(lead, case.id, "P1", reason=" ")
    events = [e for e in history(db, case.id)[2] if e.event_type == "priority_changed"]
    assert [json.loads(e.detail_json)["to"] for e in events] == ["P2", "P4"]


# ----------------------------------------------------------------------------- attachment and keys


def test_alert_belongs_to_at_most_one_case(db, svc, people):
    uids = insert(db, wazuh_alert("a"), wazuh_alert("b", agent_id="002"))
    first = make_case(svc, people["alice"], alerts=[uids["a"]])
    second = make_case(svc, people["alice"], key="other-key")
    with pytest.raises(CaseError, match="already belongs"):
        svc.attach_alert(people["alice"], second.id, uids["a"], reason="also here?")
    svc.attach_alert(people["alice"], second.id, uids["b"], reason="related")
    assert history(db, first.id)[0].alert_count == 1 and history(db, second.id)[0].alert_count == 1
    with pytest.raises(CaseError, match="does not exist"):
        svc.attach_alert(people["alice"], second.id, "nope", reason="x")


def test_one_active_case_per_key_and_previous_case_link(db, svc, people):
    alice, lead = people["alice"], people["lead"]
    first = make_case(svc, alice)
    with pytest.raises(CaseError) as info:
        make_case(svc, alice)
    assert info.value.code == "active_case_exists"
    svc.assign(alice, first.id, alice.user_id, reason="mine")
    svc.transition(alice, first.id, "investigating", reason="go")
    svc.transition(alice, first.id, "resolved", reason="r", disposition="false_positive", summary="s")
    second = make_case(svc, alice)
    assert history(db, second.id)[0].previous_case_id == first.id
    with pytest.raises(CaseError) as info:  # reopening would create two active cases for the key
        svc.transition(alice, first.id, "investigating", reason="reopen")
    assert info.value.code == "active_case_exists"
    assert history(db, first.id)[0].status == "resolved"


def test_closed_cases_accept_no_alerts(db, svc, people):
    uids = insert(db, wazuh_alert("a"))
    case = make_case(svc, people["alice"])
    other = make_case(svc, people["alice"], key="k2")
    svc.merge(people["lead"], case.id, other.id, reason="same activity")
    with pytest.raises(CaseError, match="active"):
        svc.attach_alert(people["alice"], case.id, uids["a"], reason="x")


# ----------------------------------------------------------------------------- merge


def test_merge_moves_alerts_and_closes_source_as_duplicate(db, svc, people):
    uids = insert(db, wazuh_alert("a"), wazuh_alert("b", agent_id="002"))
    source = make_case(svc, people["alice"], key="k1", priority="P1", alerts=[uids["a"]])
    target = make_case(svc, people["alice"], key="k2", priority="P3", alerts=[uids["b"]])
    with pytest.raises(AuthorizationError):
        svc.merge(people["alice"], source.id, target.id, reason="same")
    merged = svc.merge(people["lead"], source.id, target.id, reason="same attacker")
    src, src_transitions, _, src_alerts = history(db, source.id)
    tgt, _, tgt_events, tgt_alerts = history(db, target.id)
    assert (src.status, src.disposition, src.merged_into_case_id, src.alert_count) == ("closed", "duplicate", target.id, 0)
    assert src_transitions[-1].to_status == "closed" and src_alerts == []
    assert {a.alert_uid for a in tgt_alerts} == set(uids.values()) and tgt.alert_count == 2
    assert merged.priority == "P1" and "merged_in" in [e.event_type for e in tgt_events]


def test_only_new_cases_can_be_merged(db, svc, people):
    source = make_case(svc, people["alice"], key="k1")
    target = make_case(svc, people["alice"], key="k2")
    svc.assign(people["alice"], source.id, people["alice"].user_id, reason="mine")
    with pytest.raises(TransitionRejected):
        svc.merge(people["lead"], source.id, target.id, reason="x")
    with pytest.raises(CaseError):
        svc.merge(people["lead"], target.id, target.id, reason="x")
    with pytest.raises(TransitionRejected, match="merg"):
        svc.transition(people["lead"], target.id, "closed", reason="x", disposition="duplicate", summary="s")


# ----------------------------------------------------------------------------- concurrency


def test_stale_version_is_rejected(db, svc, people):
    alice = people["alice"]
    case = make_case(svc, alice)
    svc.assign(alice, case.id, alice.user_id, reason="mine", expected_version=1)
    with pytest.raises(ConcurrentModification):
        svc.transition(alice, case.id, "investigating", reason="go", expected_version=1)
    current = history(db, case.id)[0].version
    assert svc.transition(alice, case.id, "investigating", reason="go", expected_version=current).status == "investigating"


def test_concurrent_creation_for_one_key_yields_one_case(db, people):
    results, errors = [], []
    barrier = threading.Barrier(6)

    def worker():
        service = CaseService(db)
        barrier.wait()
        try:
            results.append(make_case(service, people["alice"], key="contended").id)
        except CaseError as error:
            errors.append(error.code)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 1 and errors == ["active_case_exists"] * 5
    with db.read() as session:
        assert len(session.execute(select(Case).where(Case.correlation_key == "contended")).scalars().all()) == 1
        assert verify_chain(session).valid


def test_partial_unique_index_rejects_a_second_active_case_directly(db, svc, people):
    make_case(svc, people["alice"])
    with pytest.raises(IntegrityError, match="UNIQUE"):
        with db.write() as session:
            session.execute(text(
                "INSERT INTO cases (title, status, priority, correlation_key, origin, alert_count, created_by, created_at, "
                f"updated_at, version) VALUES ('x', 'open', 'P3', '{KEY.replace(chr(39), chr(39) * 2)}', 'manual', 0, 'x', "
                "'2026-01-01T00:00:00.000000+00:00', '2026-01-01T00:00:00.000000+00:00', 1)"
            ))
