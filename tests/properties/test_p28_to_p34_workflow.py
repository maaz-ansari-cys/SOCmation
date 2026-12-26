"""M5 properties.

P28 Timeline ordering (Req 13.4): the case timeline is ordered by time, then kind, then id, and is complete.
P29 Playbook action order (Req 15.1): actions run and are recorded in their configured order.
P30 Class D never auto-executes (Req 15.2, 15.3): a restricted action only ever yields an approval request.
P31 Kill switch (Req 15.4): with the kill switch on, no action executes and nothing is written by actions.
P32 Idempotency (Req 15.6): reprocessing events any number of times never runs an action again.
P33 Separation of duties (Req 16.2, 16.3): a decision succeeds only for a Lead who is not the requester.
P34 Notification rate limit (Req 17.3): within any window, at most the limit of one type per case and
    recipient is delivered; the rest are suppressed.
"""

from __future__ import annotations

import tempfile
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import func, select, text

from socmation.auth.principal import AuthorizationError, Principal
from socmation.auth.users import UserService
from socmation.cases.evidence import case_timeline
from socmation.cases.service import CaseError, CaseService
from socmation.config.settings import NotificationsConfig, Playbook, PlaybookAction, WorkflowConfig
from socmation.persistence.models import (
    ActionRun,
    ApprovalRequest,
    CaseEvidence,
    CaseTask,
    DomainEvent,
    Notification,
    PlaybookRun,
)
from socmation.workflow.approvals import ApprovalService
from socmation.workflow.catalog import ACTION_RISK_CLASSES, AUTOMATIC_ACTIONS, RESTRICTED_ACTIONS
from socmation.workflow.engine import WorkflowEngine
from socmation.workflow.notifications import InAppChannel, Notifier
from tests.dbsupport import make_database
from tests.m4support import NOW, PASSWORD, Clock, users


@pytest.fixture(scope="module")
def world():
    directory = Path(tempfile.mkdtemp(prefix="socm_m5p_"))
    database = make_database(directory / "p.db")
    people = users(database)
    people["lead2"] = Principal(
        "lead2", "lead", UserService(database, clock=Clock()).create_user(people["admin"], "lead2", PASSWORD, "lead"))
    yield database, people
    database.dispose()


def _case(database, people, priority="P1") -> int:
    return CaseService(database, clock=Clock()).create_case(
        people["alice"], title=f"case {uuid.uuid4().hex[:8]}", priority=priority, reason="property").id


def _workflow(actions: list[str], *, kill: bool = False) -> WorkflowConfig:
    return WorkflowConfig(kill_switch=kill, playbooks=[Playbook(
        id=f"pb_{uuid.uuid4().hex[:10]}", trigger="case.created", actions=[PlaybookAction(action=a) for a in actions])])


def _runs(database, case_id):
    with database.read() as session:
        run = session.execute(select(PlaybookRun).where(PlaybookRun.case_id == case_id)).scalar_one()
        actions = session.execute(select(ActionRun).where(ActionRun.playbook_run_id == run.id).order_by(ActionRun.id)).scalars().all()
        return run, actions


def _count(database, model, *where) -> int:
    with database.read() as session:
        return session.scalar(select(func.count(model.id)).where(*where))


action_lists = st.lists(st.sampled_from(sorted(ACTION_RISK_CLASSES)), min_size=1, max_size=6)
automatic_lists = st.lists(st.sampled_from(sorted(AUTOMATIC_ACTIONS)), min_size=1, max_size=6)


# ----------------------------------------------------------------------------- P28


@given(offsets=st.lists(st.tuples(st.sampled_from(["note", "priority"]), st.integers(-3600, 3600)), min_size=1, max_size=8))
def test_p28_timeline_is_chronological_and_complete(world, offsets):
    database, people = world
    case_id = _case(database, people, "P4")
    for n, (kind, offset) in enumerate(offsets):
        moment = NOW + timedelta(seconds=offset)
        service = CaseService(database, clock=lambda m=moment: m)
        if kind == "note":
            service.add_evidence(people["alice"], case_id, "note", f"note:{n}", {"n": n}, reason="p28")
        else:
            service.set_priority(people["lead"], case_id, ("P1", "P2", "P3", "P4")[n % 4], reason="p28")
    with database.read() as session:
        items = case_timeline(session, case_id)
    rank = {"transition": 0, "event": 1, "evidence": 2}
    keys = [(i["at"], rank[i["kind"]], i["id"]) for i in items]
    assert keys == sorted(keys)
    assert sum(i["kind"] == "evidence" for i in items) == sum(k == "note" for k, _ in offsets)


# ----------------------------------------------------------------------------- P29, P30


@given(actions=automatic_lists)
def test_p29_actions_run_in_configured_order(world, actions):
    database, people = world
    case_id = _case(database, people)
    WorkflowEngine(database, workflow=_workflow(actions), clock=Clock()).process_pending()
    run, recorded = _runs(database, case_id)
    assert run.status == "completed"
    assert [(a.position, a.action_name, a.status) for a in recorded] == [(i, a, "executed") for i, a in enumerate(actions)]
    with database.read() as session:
        evidence = session.execute(select(CaseEvidence).where(CaseEvidence.case_id == case_id, CaseEvidence.source == "system")
                                   .order_by(CaseEvidence.id)).scalars().all()
    expected = [{"add_case_note": "note", "snapshot_enrichment": "enrichment"}[a] for a in actions if a != "notify_leads"]
    assert [e.evidence_type for e in evidence] == expected


@given(actions=action_lists, kill=st.booleans())
def test_p30_class_d_never_executes_automatically(world, actions, kill):
    database, people = world
    case_id = _case(database, people)
    WorkflowEngine(database, workflow=_workflow(actions, kill=kill), clock=Clock()).process_pending()
    _, recorded = _runs(database, case_id)
    restricted = [a for a in recorded if a.risk_class == "D"]
    assert all(a.status != "executed" for a in restricted)
    if not kill:
        assert all(a.status == "approval_requested" for a in restricted)
    with database.read() as session:
        requests = session.execute(select(ApprovalRequest).where(ApprovalRequest.case_id == case_id)).scalars().all()
    assert len(requests) == (0 if kill else sum(a in RESTRICTED_ACTIONS for a in actions))
    assert all(r.status == "pending" and r.manual_task_id is None for r in requests)
    assert _count(database, CaseTask, CaseTask.case_id == case_id, CaseTask.origin == "approval") == 0


# ----------------------------------------------------------------------------- P31, P32


@given(actions=action_lists)
def test_p31_kill_switch_stops_every_action(world, actions):
    database, people = world
    case_id = _case(database, people)
    WorkflowEngine(database, workflow=_workflow(actions, kill=True), clock=Clock()).process_pending()
    run, recorded = _runs(database, case_id)
    assert run.status == "halted" and {a.status for a in recorded} == {"skipped_kill_switch"}
    assert _count(database, CaseEvidence, CaseEvidence.case_id == case_id) == 0
    assert _count(database, ApprovalRequest, ApprovalRequest.case_id == case_id) == 0
    assert _count(database, Notification, Notification.case_id == case_id,
                  Notification.notification_type == "playbook.notify_leads") == 0


@given(actions=action_lists, repeats=st.integers(1, 3))
def test_p32_reprocessing_never_repeats_an_action(world, actions, repeats):
    database, people = world
    case_id = _case(database, people)
    workflow = _workflow(actions)
    WorkflowEngine(database, workflow=workflow, clock=Clock()).process_pending()

    def snapshot():
        return tuple(_count(database, model, model.case_id == case_id)
                     for model in (PlaybookRun, ApprovalRequest, Notification, CaseEvidence)) + (_count(database, ActionRun),)

    before = snapshot()
    for _ in range(repeats):
        with database.write() as session:
            session.execute(text("UPDATE domain_events SET processed_at = NULL WHERE case_id = :c"), {"c": case_id})
        WorkflowEngine(database, workflow=workflow, clock=Clock()).process_pending()
    assert snapshot() == before
    assert _count(database, DomainEvent, DomainEvent.processed_at.is_(None)) == 0


# ----------------------------------------------------------------------------- P33


NAMES = ("alice", "bob", "lead", "lead2", "admin")


@given(requester=st.sampled_from(NAMES), decider=st.sampled_from(NAMES), approve=st.booleans())
def test_p33_separation_of_duties(world, requester, decider, approve):
    database, people = world
    case_id = _case(database, people)
    service = ApprovalService(database, clock=Clock())
    request = service.request(people[requester], case_id, "isolate_host", justification="property")
    allowed = people[decider].role == "lead" and decider != requester
    try:
        result = service.decide(people[decider], request.id, approve=approve, comment="property")
        assert allowed and result.status == ("approved" if approve else "rejected")
    except (AuthorizationError, CaseError):
        assert not allowed
    with database.read() as session:
        row = session.get(ApprovalRequest, request.id)
        assert row.status == (("approved" if approve else "rejected") if allowed else "pending")
        assert row.decided_by_user_id != row.requester_user_id or row.decided_by_user_id is None
        assert (row.manual_task_id is not None) == (allowed and approve)


# ----------------------------------------------------------------------------- P34


@given(
    gaps=st.lists(st.integers(0, 1800), min_size=1, max_size=12),
    limit=st.integers(1, 4),
    window=st.sampled_from([600, 3600]),
)
def test_p34_rate_limit_per_type_case_and_recipient(world, gaps, limit, window):
    database, people = world
    case_id = _case(database, people, "P4")
    config = NotificationsConfig(rate_limit_count=limit, rate_limit_window_seconds=window)
    recipient = people["lead"].user_id
    moment, tag = NOW, uuid.uuid4().hex[:8]
    for n, gap in enumerate(gaps):
        moment += timedelta(seconds=gap)
        with database.write() as session:
            Notifier(session, config, InAppChannel(), moment).notify(
                [recipient], notification_type="property.p34", case_id=case_id, subject="s", body="b",
                dedup_base=f"p34:{tag}:{n}")
    with database.read() as session:
        rows = session.execute(select(Notification).where(Notification.case_id == case_id).order_by(Notification.id)).scalars().all()
    assert len(rows) == len(gaps)
    delivered = [r.created_at for r in rows if r.status == "delivered"]
    for at in delivered:
        assert sum(at - timedelta(seconds=window) <= other <= at for other in delivered) <= limit
    for row in rows:  # anything suppressed had the limit already reached inside its window
        if row.status == "suppressed":
            start = row.created_at - timedelta(seconds=window)
            assert sum(start <= d <= row.created_at for d in delivered) >= limit
