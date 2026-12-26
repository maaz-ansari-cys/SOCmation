"""M4 properties.

P24 Single active case per correlation key (Req 11.2, 11.5): for any sequence of engine runs and
    analyst actions, no two active cases share a correlation key.
P25 Automation never lowers case priority (Req 11.3).
P26 Illegal transition rejection (Req 12.2): a non-permitted transition is rejected and nothing changes.
P27 Automation transition restriction (Req 12.4): an automated actor never reaches Resolved or Closed.
P35 Service-layer authorization (Req 18.4): any operation by a role lacking permission is rejected.
P36 Audit append-only (Req 19.2): earlier audit events never change; the trail only grows.
P37 Audit hash chain integrity (Req 19.3): altering any event breaks verification at that event.
"""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import func, select

from socmation.audit.writer import AuditWriter, stored_events, verify_events
from socmation.auth.principal import PERMISSIONS, SYSTEM, AuthorizationError, Principal
from socmation.cases.engine import CaseEngine
from socmation.cases.lifecycle import (
    ACTIVE,
    CLOSED,
    DISPOSITIONS,
    RESOLVED,
    STATUSES,
    TRANSITIONS,
    TransitionRejected,
    TransitionRequest,
    check_transition,
    priority_rank,
)
from socmation.cases.service import CaseError, CaseService
from socmation.persistence.models import Case
from socmation.persistence.repositories import CaseRepository
from tests.dbsupport import make_database
from tests.m4support import NOW, assess, correlated, users

PRIORITIES = ("P1", "P2", "P3", "P4")


@pytest.fixture(scope="module")
def world():
    directory = Path(tempfile.mkdtemp(prefix="socm_m4p_"))
    database = make_database(directory / "p.db")
    people = users(database)
    yield database, people
    database.dispose()


def _ns() -> str:
    return uuid.uuid4().hex[:10]


def _active_keys_are_unique(database) -> bool:
    with database.read() as session:
        rows = session.execute(
            select(Case.correlation_key, func.count())
            .where(Case.correlation_key.is_not(None), Case.status.in_(sorted(ACTIVE)))
            .group_by(Case.correlation_key)
        ).all()
    return all(count == 1 for _, count in rows)


# ----------------------------------------------------------------------------- P24, P25


step = st.one_of(
    st.tuples(st.just("alert"), st.integers(0, 2), st.sampled_from(PRIORITIES)),
    st.tuples(st.just("resolve"), st.integers(0, 2), st.just(None)),
    st.tuples(st.just("reopen"), st.integers(0, 2), st.just(None)),
    st.tuples(st.just("manual"), st.integers(0, 2), st.sampled_from(PRIORITIES)),
)


@given(steps=st.lists(step, min_size=1, max_size=12))
def test_p24_p25_one_active_case_per_key_and_priority_never_lowered_by_automation(world, steps):
    database, people = world
    alice, ns = people["alice"], _ns()
    service, engine = CaseService(database), CaseEngine(database)
    agents = [f"{ns}-{i}" for i in range(3)]
    for n, (kind, agent_index, priority) in enumerate(steps):
        agent = agents[agent_index]
        key = f'agent_id="{agent}"|src_ip="203.0.113.9"'
        if kind == "alert":
            with database.read() as session:
                before = CaseRepository(session).active_for_key(key)
                before_priority = before.priority if before else None
            correlated(database, (f"{ns}-{n}", priority, {"seconds": n, "agent_id": agent, "rule_id": str(7000 + n), "location": ns}))
            engine.evaluate_pending()
            with database.read() as session:
                after = CaseRepository(session).active_for_key(key)
            if before_priority is not None:  # P25: automated attachment never lowers priority
                assert after is not None and priority_rank(after.priority) <= priority_rank(before_priority)
                assert after.priority == min(before_priority, priority, key=priority_rank)
        elif kind == "manual":
            try:
                service.create_case(alice, title="manual", priority=priority, reason="r", correlation_key=key)
            except CaseError as error:
                assert error.code == "active_case_exists"
        else:
            with database.read() as session:
                repo = CaseRepository(session)
                case = repo.active_for_key(key) if kind == "resolve" else repo.latest_inactive_for_key(key)
            if case is None:
                continue
            try:
                if kind == "resolve":
                    if case.status == "new":
                        service.assign(alice, case.id, alice.user_id, reason="mine")
                    if case.status in ("new", "open"):
                        service.transition(alice, case.id, "investigating", reason="go")
                    if case.status == "escalated":
                        continue
                    service.transition(alice, case.id, "resolved", reason="r", disposition="false_positive", summary="s")
                elif case.status == "resolved":
                    service.transition(alice, case.id, "investigating", reason="reopen")
            except (CaseError, TransitionRejected) as error:
                assert getattr(error, "code", "") in ("active_case_exists", "not_permitted")
        assert _active_keys_are_unique(database)


# ----------------------------------------------------------------------------- P26


paths = {
    "new": [], "open": [("open", {})], "investigating": [("open", {}), ("investigating", {})],
    "escalated": [("open", {}), ("investigating", {}), ("escalated", {"escalation_target": "L2"})],
    "resolved": [("open", {}), ("investigating", {}), ("resolved", {"disposition": "false_positive", "summary": "s"})],
}


@given(
    start=st.sampled_from(sorted(paths)),
    target=st.sampled_from(STATUSES),
    actor_name=st.sampled_from(["alice", "lead", "admin"]),
)
def test_p26_illegal_transitions_are_rejected_and_nothing_changes(world, start, target, actor_name):
    database, people = world
    actor, lead = people[actor_name], people["lead"]
    service = CaseService(database)
    case = service.create_case(lead, title="t", priority="P3", reason="r", correlation_key=f"p26-{_ns()}")
    for status, extra in paths[start]:
        service.transition(lead, case.id, status, reason="setup", **extra)
    allowed = actor.role in TRANSITIONS.get((start, target), frozenset())
    if allowed:
        return  # legal transitions are covered elsewhere; this property is about rejection
    with database.read() as session:
        before = session.get(Case, case.id)
        snapshot = (before.status, before.version, before.priority, before.disposition)
        transitions = len(CaseRepository(session).transitions_of(case.id))
    with pytest.raises((TransitionRejected, CaseError)):
        service.transition(actor, case.id, target, reason="try", disposition="false_positive", summary="s",
                           escalation_target="L2")
    with database.read() as session:
        after = session.get(Case, case.id)
        assert (after.status, after.version, after.priority, after.disposition) == snapshot
        assert len(CaseRepository(session).transitions_of(case.id)) == transitions


# ----------------------------------------------------------------------------- P27


@given(
    from_status=st.sampled_from(STATUSES),
    to_status=st.sampled_from(STATUSES),
    reason=st.text(max_size=10),
    disposition=st.one_of(st.none(), st.sampled_from(DISPOSITIONS)),
    summary=st.one_of(st.none(), st.text(max_size=10)),
    target=st.one_of(st.none(), st.text(max_size=5)),
    merged=st.one_of(st.none(), st.integers(1, 9)),
)
def test_p27_automation_never_resolves_or_closes(from_status, to_status, reason, disposition, summary, target, merged):
    request = TransitionRequest(from_status, to_status, "system", reason, disposition, summary, target, merged)
    try:
        check_transition(request)
    except TransitionRejected:
        return
    assert to_status not in (RESOLVED, CLOSED)
    assert (from_status, to_status) == ("new", "open")


# ----------------------------------------------------------------------------- P35


OPERATIONS = ("case.create", "case.assign_other", "case.lower_priority", "case.merge", "user.manage")


@given(operation=st.sampled_from(OPERATIONS), actor_name=st.sampled_from(["alice", "lead", "admin"]))
def test_p35_service_layer_enforces_roles(world, operation, actor_name):
    from socmation.auth.users import UserService

    database, people = world
    actor, lead = people[actor_name], people["lead"]
    service = CaseService(database)
    a = service.create_case(lead, title="a", priority="P2", reason="r", correlation_key=f"p35-{_ns()}")
    b = service.create_case(lead, title="b", priority="P2", reason="r", correlation_key=f"p35-{_ns()}")
    calls = {
        "case.create": lambda: service.create_case(actor, title="c", priority="P3", reason="r"),
        "case.assign_other": lambda: service.assign(actor, a.id, people["bob"].user_id, reason="r"),
        "case.lower_priority": lambda: service.set_priority(actor, a.id, "P4", reason="r"),
        "case.merge": lambda: service.merge(actor, a.id, b.id, reason="r"),
        "user.manage": lambda: UserService(database).create_user(actor, f"u{_ns()}", "a long password!", "l1"),
    }
    permitted = actor.role in PERMISSIONS[operation]
    if permitted:
        calls[operation]()
    else:
        with pytest.raises(AuthorizationError):
            calls[operation]()


# ----------------------------------------------------------------------------- P36, P37


audit_entry = st.fixed_dictionaries({
    "actor": st.text(min_size=1, max_size=12),
    "actor_role": st.sampled_from(["system", "l1", "lead", "admin", "anonymous"]),
    "action": st.sampled_from(["case.create", "case.transition", "auth.login", "user.create"]),
    "target_id": st.one_of(st.none(), st.integers(1, 10**6)),
    "outcome": st.sampled_from(["success", "rejected", "denied"]),
    "detail": st.dictionaries(st.text(min_size=1, max_size=5), st.one_of(st.integers(), st.text(max_size=8)), max_size=3),
})


@given(batches=st.lists(st.lists(audit_entry, min_size=1, max_size=4), min_size=1, max_size=4))
def test_p36_audit_trail_only_grows(world, batches):
    database, _ = world
    with database.read() as session:
        previous = stored_events(session)
    for batch in batches:
        with database.write() as session:
            writer = AuditWriter(session)
            for entry in batch:
                writer.append(target_type="case", at=NOW, **entry)
        with database.read() as session:
            current = stored_events(session)
        assert current[: len(previous)] == previous
        assert len(current) == len(previous) + len(batch)
        previous = current
    assert verify_events(previous).valid


@given(data=st.data())
def test_p37_any_alteration_breaks_the_chain(world, data):
    database, _ = world
    entries = data.draw(st.lists(audit_entry, min_size=2, max_size=5))
    with database.write() as session:
        writer = AuditWriter(session)
        for entry in entries:
            writer.append(target_type="case", at=NOW, **entry)
    with database.read() as session:
        events = stored_events(session)
    assert verify_events(events).valid
    # Tamper with one of the events written in this example (the shared chain grows across examples).
    index = len(events) - len(entries) + data.draw(st.integers(0, len(entries) - 1))
    field = data.draw(st.sampled_from(
        ["actor", "actor_role", "action", "target_id", "outcome", "detail_json", "created_at", "prev_hash", "entry_hash"]
    ))
    tampered = [dict(e) for e in events]
    original = tampered[index][field]
    replacement = data.draw(st.text(min_size=1, max_size=12).filter(lambda v: v != original))
    tampered[index][field] = replacement
    result = verify_events(tampered)
    assert not result.valid and result.first_invalid_id == events[index]["id"]
