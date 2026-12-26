"""M5 workflow engine, approvals and notifications (Requirements 15, 16, 17)."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from socmation.auth.principal import AuthorizationError
from socmation.cases.service import CaseError, CaseService
from socmation.config.settings import NotificationsConfig, PlaybookAction, WorkflowConfig
from socmation.persistence.models import (
    ActionRun,
    ApprovalRequest,
    AuditEvent,
    Case,
    CaseEvidence,
    CaseTask,
    CaseTransition,
    DomainEvent,
    Notification,
    PlaybookRun,
)
from socmation.workflow import workflow_cli
from socmation.workflow.approvals import ApprovalService
from socmation.workflow.engine import idempotency_key
from socmation.workflow.notifications import NotificationService
from tests.m4support import NOW, Clock
from tests.m5support import QUIET_GROUPS, SETTINGS, make_case, run_workflow


def rows(db, model, *where):
    with db.read() as session:
        return session.execute(select(model).where(*where).order_by(model.id)).scalars().all()


def approvals(db):
    return ApprovalService(db, clock=Clock())


def config(**changes) -> WorkflowConfig:
    return SETTINGS.workflow.model_copy(update=changes)


# ----------------------------------------------------------------------------- playbooks (15.1-15.6)


def test_configured_playbooks_run_in_order_and_record_system_runs(db, people):
    case = make_case(db)
    summary = run_workflow(db)
    runs = {r.playbook_id: r for r in rows(db, PlaybookRun)}
    assert set(runs) == {"high_priority_triage", "brute_force_containment"}
    assert all(r.status == "completed" for r in runs.values())
    triage = rows(db, ActionRun, ActionRun.playbook_run_id == runs["high_priority_triage"].id)
    assert [(a.position, a.action_name, a.risk_class, a.status) for a in triage] == [
        (0, "add_case_note", "A", "executed"), (1, "snapshot_enrichment", "A", "executed"),
        (2, "notify_leads", "B", "executed"),
    ]
    assert all(a.actor == "system" and a.inputs_json and a.outputs_json for a in triage)
    assert {e.evidence_type for e in rows(db, CaseEvidence, CaseEvidence.case_id == case.id)} == {"alert", "note", "enrichment"}
    assert summary.approvals_requested == 1 and summary.failed == 0
    assert all(e.processed_at is not None for e in rows(db, DomainEvent))


def test_restricted_action_only_creates_an_approval_request(db, people):
    case = make_case(db)
    run_workflow(db)
    (action,) = rows(db, ActionRun, ActionRun.action_name == "request_ip_block")
    (request,) = rows(db, ApprovalRequest)
    assert (action.risk_class, action.status) == ("D", "approval_requested")
    assert (request.case_id, request.action_name, request.status, request.action_run_id) == (case.id, "request_ip_block", "pending", action.id)
    assert request.requested_by == "system:workflow" and request.requester_user_id is None
    assert '"targets": ["203.0.113.9"]' in request.params_json
    assert request.justification and request.expires_at > request.created_at


def test_class_d_executed_is_impossible_in_the_database(db, people):
    make_case(db)
    run_workflow(db)
    with pytest.raises(IntegrityError):
        with db.write() as session:
            session.execute(text("DROP TRIGGER trg_action_runs_no_update"))
            session.execute(text("UPDATE action_runs SET status = 'executed' WHERE risk_class = 'D'"))


def test_playbook_conditions_are_respected(db, people):
    low = CaseService(db, clock=Clock()).create_case(people["alice"], title="low", priority="P3", reason="r")
    quiet = make_case(db, ns="quiet", groups=QUIET_GROUPS)
    run_workflow(db)
    assert [(r.playbook_id, r.case_id) for r in rows(db, PlaybookRun)] == [("high_priority_triage", quiet.id)]
    assert low.id != quiet.id


def test_kill_switch_stops_every_action(db, people):
    make_case(db)
    summary = run_workflow(db, workflow=config(kill_switch=True))
    assert summary.executed == 0 and summary.approvals_requested == 0
    assert {r.status for r in rows(db, PlaybookRun)} == {"halted"}
    assert {a.status for a in rows(db, ActionRun)} == {"skipped_kill_switch"}
    assert rows(db, ApprovalRequest) == []
    assert {e.evidence_type for e in rows(db, CaseEvidence)} == {"alert"}


def test_events_are_processed_once_and_actions_are_idempotent(db, people):
    make_case(db)
    run_workflow(db)
    before = (len(rows(db, ActionRun)), len(rows(db, ApprovalRequest)), len(rows(db, Notification)), len(rows(db, CaseEvidence)))
    with db.write() as session:  # force reprocessing of every event
        session.execute(text("UPDATE domain_events SET processed_at = NULL"))
    run_workflow(db)
    after = (len(rows(db, ActionRun)), len(rows(db, ApprovalRequest)), len(rows(db, Notification)), len(rows(db, CaseEvidence)))
    assert after == before
    run = rows(db, PlaybookRun)[0]
    assert rows(db, ActionRun, ActionRun.playbook_run_id == run.id)[0].idempotency_key == idempotency_key(
        run.playbook_id, run.domain_event_id, 0)


def test_failing_action_is_recorded_and_later_actions_do_not_run(db, people, monkeypatch):
    from socmation.workflow import actions

    def broken(ctx):
        raise RuntimeError("enrichment store unavailable")

    monkeypatch.setitem(actions.HANDLERS, "snapshot_enrichment", broken)
    make_case(db, groups=QUIET_GROUPS)
    run_workflow(db)
    (run,) = rows(db, PlaybookRun)
    statuses = [(a.action_name, a.status) for a in rows(db, ActionRun)]
    assert run.status == "failed"
    assert statuses == [("add_case_note", "executed"), ("snapshot_enrichment", "failed"), ("notify_leads", "not_run")]
    assert "unavailable" in rows(db, ActionRun, ActionRun.status == "failed")[0].error


def test_workflow_never_changes_case_lifecycle(db, people):
    case = make_case(db)
    run_workflow(db)
    (after,) = rows(db, Case)
    assert (after.status, after.assignee_id, after.priority, after.disposition) == ("new", None, case.priority, None)
    assert {t.actor for t in rows(db, CaseTransition)} == {"system:case_engine"}


def test_unknown_action_fails_configuration():
    with pytest.raises(ValueError):
        PlaybookAction(action="delete_everything")


def test_workflow_cli_reports_and_is_idempotent(db, people, tmp_path, monkeypatch):
    make_case(db)
    from io import StringIO

    out = StringIO()
    assert workflow_cli.main(["--database", str(db.path)], out=out) == 0
    assert "approvals requested  1" in out.getvalue()
    out = StringIO()
    assert workflow_cli.main(["--database", str(db.path)], out=out) == 0
    assert "events processed     0" in out.getvalue()


# ----------------------------------------------------------------------------- approvals (16.1-16.5)


def test_lead_approval_creates_required_manual_task_and_nothing_executes(db, people):
    case = make_case(db)
    run_workflow(db)
    (request,) = rows(db, ApprovalRequest)
    view = approvals(db).decide(people["lead"], request.id, approve=True, comment="block at the perimeter firewall")
    (decided,) = rows(db, ApprovalRequest)
    task = rows(db, CaseTask, CaseTask.id == decided.manual_task_id)[0]
    assert (view.status, decided.decided_by_user_id, decided.decision_comment) == ("approved", people["lead"].user_id, "block at the perimeter firewall")
    assert decided.decided_at is not None
    assert (task.origin, task.required, task.status, task.approval_request_id) == ("approval", True, "open", request.id)
    assert "does not perform this action" in task.description
    with pytest.raises(CaseError) as error:
        approvals(db).decide(people["lead"], request.id, approve=False, comment="again")
    assert error.value.code == "approval_not_pending"
    assert rows(db, AuditEvent, AuditEvent.action == "approval.decide")[0].actor == "user:lead"
    assert case.id == task.case_id


def test_only_leads_decide(db, people):
    make_case(db)
    run_workflow(db)
    (request,) = rows(db, ApprovalRequest)
    for name in ("alice", "admin"):
        with pytest.raises(AuthorizationError):
            approvals(db).decide(people[name], request.id, approve=True, comment="ok")
    assert rows(db, ApprovalRequest)[0].status == "pending"
    denied = rows(db, AuditEvent, AuditEvent.action == "approval.decide")
    assert [d.outcome for d in denied] == ["denied", "denied"] and denied[0].target_type == "approval"


def test_requester_cannot_decide_own_request(db, people):
    from socmation.auth.principal import Principal
    from socmation.auth.users import UserService
    from tests.m4support import PASSWORD

    case = make_case(db)
    lead2 = Principal("lead2", "lead", UserService(db, clock=Clock()).create_user(people["admin"], "lead2", PASSWORD, "lead"))
    view = approvals(db).request(people["lead"], case.id, "isolate_host", justification="ransomware beacon")
    with pytest.raises(CaseError) as error:
        approvals(db).decide(people["lead"], view.id, approve=True, comment="self")
    assert error.value.code == "separation_of_duties"
    assert approvals(db).decide(lead2, view.id, approve=False, comment="not enough evidence").status == "rejected"
    (row,) = rows(db, ApprovalRequest)
    assert (row.requester_user_id, row.decided_by_user_id, row.manual_task_id) == (people["lead"].user_id, lead2.user_id, None)
    with pytest.raises(IntegrityError):  # also enforced by the database
        with db.write() as session:
            session.execute(text("UPDATE approval_requests SET decided_by_user_id = requester_user_id"))


def test_approval_requests_need_a_restricted_action_and_justification(db, people):
    case = make_case(db)
    with pytest.raises(CaseError) as error:
        approvals(db).request(people["alice"], case.id, "add_case_note", justification="x")
    assert error.value.code == "not_restricted"
    with pytest.raises(CaseError) as error:
        approvals(db).request(people["alice"], case.id, "disable_account", justification="  ")
    assert error.value.code == "justification_required"
    view = approvals(db).request(people["alice"], case.id, "disable_account", justification="compromised", params={"user": "bob"})
    (row,) = rows(db, ApprovalRequest)
    assert (row.id, row.requested_by, row.status) == (view.id, "user:alice", "pending")


def test_expired_requests_cannot_be_decided(db, people):
    from datetime import timedelta

    case = make_case(db)
    view = approvals(db).request(people["alice"], case.id, "run_command", justification="collect triage package")
    late = Clock(NOW + timedelta(hours=SETTINGS.workflow.approval_expiry_hours + 1))
    with pytest.raises(CaseError) as error:
        ApprovalService(db, clock=late).decide(people["lead"], view.id, approve=True, comment="ok")
    assert error.value.code == "approval_expired"
    assert ApprovalService(db, clock=late).expire_pending() == 1
    assert rows(db, ApprovalRequest)[0].status == "expired"


def test_approved_manual_task_blocks_resolution_until_done(db, people):
    case = make_case(db, groups=QUIET_GROUPS)
    view = approvals(db).request(people["alice"], case.id, "isolate_host", justification="beaconing")
    approvals(db).decide(people["lead"], view.id, approve=True, comment="isolate via EDR console")
    svc = CaseService(db, clock=Clock())
    alice = people["alice"]
    svc.assign(alice, case.id, alice.user_id, reason="mine")
    svc.transition(alice, case.id, "investigating", reason="go")
    for task in rows(db, CaseTask, CaseTask.origin == "template"):
        svc.update_task(alice, task.id, status="done", reason="ok")
    with pytest.raises(Exception) as error:
        svc.transition(alice, case.id, "resolved", reason="r", disposition="true_positive", summary="s")
    assert getattr(error.value, "code", None) == "required_tasks_incomplete"
    manual = rows(db, CaseTask, CaseTask.origin == "approval")[0]
    with pytest.raises(AuthorizationError):
        svc.update_task(alice, manual.id, status="cancelled", reason="skip")
    svc.update_task(alice, manual.id, status="done", reason="isolated in EDR, ticket 42")
    assert svc.transition(alice, case.id, "resolved", reason="r", disposition="true_positive", summary="s").status == "resolved"


# ----------------------------------------------------------------------------- notifications (17.1-17.3)


def test_case_created_and_approval_requested_notify_the_right_users(db, people):
    case = make_case(db)
    run_workflow(db)
    by_type = {}
    for n in rows(db, Notification):
        by_type.setdefault(n.notification_type, set()).add(n.recipient_user_id)
    ids = {name: p.user_id for name, p in people.items()}
    assert by_type["case.created"] == {ids["lead"], ids["alice"], ids["bob"]}
    assert by_type["approval.requested"] == {ids["lead"]}
    assert by_type["playbook.notify_leads"] == {ids["lead"]}
    assert all(n.status == "delivered" and n.channel == "in_app" for n in rows(db, Notification))
    inbox = NotificationService(db).inbox(people["lead"])
    assert {i["type"] for i in inbox} == {"case.created", "approval.requested", "playbook.notify_leads"}
    assert NotificationService(db).mark_read(people["alice"], inbox[0]["id"]) is False
    assert NotificationService(db).mark_read(people["lead"], inbox[0]["id"]) is True
    assert all(i["case_id"] == case.id for i in inbox)


def test_escalation_notifies_leads_and_assignee(db, people):
    case = make_case(db, groups=QUIET_GROUPS)
    svc = CaseService(db, clock=Clock())
    svc.assign(people["alice"], case.id, people["alice"].user_id, reason="mine")
    svc.transition(people["alice"], case.id, "investigating", reason="go")
    svc.transition(people["alice"], case.id, "escalated", reason="needs L2", escalation_target="L2 on-call")
    run_workflow(db)
    recipients = {n.recipient_user_id for n in rows(db, Notification, Notification.notification_type == "case.escalated")}
    assert recipients == {people["lead"].user_id, people["alice"].user_id}


def test_rate_limit_suppresses_repeated_notifications(db, people):
    case = make_case(db, groups=QUIET_GROUPS)
    for n in range(5):  # five approval requests on one case within the window
        approvals(db).request(people["alice"], case.id, "run_command", justification=f"step {n}")
    run_workflow(db, notifications=NotificationsConfig(rate_limit_count=3))
    statuses = [n.status for n in rows(db, Notification, Notification.notification_type == "approval.requested")]
    assert statuses == ["delivered"] * 3 + ["suppressed"] * 2


def test_delivery_failures_are_recorded_and_retried(db, people):
    class Broken:
        name = "in_app"

        def deliver(self, notification):
            raise ConnectionError("channel down")

    make_case(db, groups=QUIET_GROUPS)
    run_workflow(db, workflow=config(playbooks=[]), channel=Broken())
    failed = rows(db, Notification)
    assert failed and all(n.status == "pending" and n.attempts == 1 and "channel down" in n.last_error for n in failed)
    service = NotificationService(db, config=NotificationsConfig(max_delivery_attempts=2), channel=Broken())
    assert service.retry_pending() == 0
    assert {(n.status, n.attempts) for n in rows(db, Notification)} == {("failed", 2)}
    with db.read() as session:
        assert session.scalar(select(func.count(Notification.id)).where(Notification.status == "delivered")) == 0
