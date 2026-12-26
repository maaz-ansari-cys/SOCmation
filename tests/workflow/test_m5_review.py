"""M5 checkpoint review: kill switch, partial failures, interruption, evidence, approvals, migration round trip."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

from socmation.audit.writer import AuditWriter, verify_chain
from socmation.cases.evidence import verify_case_evidence
from socmation.cases.service import CaseError
from socmation.persistence.migrate import downgrade, head_revision, upgrade
from socmation.persistence.models import (
    M5_TABLES,
    M6_TABLES,
    ActionRun,
    ApprovalRequest,
    AuditEvent,
    CaseEvidence,
    CaseTask,
    DomainEvent,
    PlaybookRun,
)
from socmation.workflow import engine as engine_module
from socmation.workflow.approvals import ApprovalService
from tests.m4support import NOW, Clock
from tests.m5support import QUIET_GROUPS, SETTINGS, make_case, run_workflow


def rows(db, model, *where):
    with db.read() as session:
        return session.execute(select(model).where(*where).order_by(model.id)).scalars().all()


def playbook_audits(db):
    return [json.loads(a.detail_json) for a in rows(db, AuditEvent, AuditEvent.action == "workflow.playbook_run")]


# ----------------------------------------------------------------------------- 1. kill switch


def test_kill_switch_records_halted_runs_distinct_from_success_and_never_replays(db, people):
    make_case(db)
    killed = SETTINGS.workflow.model_copy(update={"kill_switch": True})
    run_workflow(db, workflow=killed)
    runs = rows(db, PlaybookRun)
    assert {r.status for r in runs} == {"halted"} and len(runs) == 2
    assert {a.status for a in rows(db, ActionRun)} == {"skipped_kill_switch"}
    assert all(a.outputs_json is None for a in rows(db, ActionRun))
    assert {a["status"] for a in playbook_audits(db)} == {"halted"}
    # Policy: an event seen while the kill switch is on is consumed; switching it off does not replay it.
    run_workflow(db)
    assert len(rows(db, PlaybookRun)) == 2 and {r.status for r in rows(db, PlaybookRun)} == {"halted"}
    assert rows(db, ApprovalRequest) == []
    assert all(e.processed_at is not None for e in rows(db, DomainEvent))


def test_execution_states_are_distinguishable(db, people, monkeypatch):
    from socmation.workflow import actions

    ok = make_case(db, ns="ok", groups=QUIET_GROUPS)
    run_workflow(db)
    monkeypatch.setitem(actions.HANDLERS, "add_case_note", lambda ctx: 1 / 0)
    bad = make_case(db, ns="bad", groups=QUIET_GROUPS)
    run_workflow(db)
    halted = make_case(db, ns="halt", groups=QUIET_GROUPS)
    run_workflow(db, workflow=SETTINGS.workflow.model_copy(update={"kill_switch": True}))
    pending = make_case(db, ns="pend", groups=QUIET_GROUPS)  # not processed yet
    states = {r.case_id: r.status for r in rows(db, PlaybookRun)}
    assert states == {ok.id: "completed", bad.id: "failed", halted.id: "halted"}
    unprocessed = {e.case_id for e in rows(db, DomainEvent, DomainEvent.processed_at.is_(None))}
    assert unprocessed == {pending.id} and pending.id not in states


# ----------------------------------------------------------------------------- 2. partial failures and interruption


def test_partial_failure_is_final_audited_and_not_repeated(db, people, monkeypatch):
    from socmation.workflow import actions

    real = actions.HANDLERS["snapshot_enrichment"]
    monkeypatch.setitem(actions.HANDLERS, "snapshot_enrichment", lambda ctx: 1 / 0)
    case = make_case(db, groups=QUIET_GROUPS)
    run_workflow(db)
    monkeypatch.setitem(actions.HANDLERS, "snapshot_enrichment", real)
    with db.write() as session:  # reprocess with a working handler
        session.execute(text("UPDATE domain_events SET processed_at = NULL"))
    run_workflow(db)
    (run,) = rows(db, PlaybookRun)
    assert run.status == "failed"
    assert [(a.action_name, a.status) for a in rows(db, ActionRun)] == [
        ("add_case_note", "executed"), ("snapshot_enrichment", "failed"), ("notify_leads", "not_run")]
    notes = rows(db, CaseEvidence, CaseEvidence.case_id == case.id, CaseEvidence.evidence_type == "note")
    assert len(notes) == 1 and rows(db, CaseEvidence, CaseEvidence.evidence_type == "enrichment") == []
    (audit,) = playbook_audits(db)
    assert audit["status"] == "failed" and [a["status"] for a in audit["actions"]] == ["executed", "failed", "not_run"]


def test_interrupted_batch_rolls_back_completely_and_reruns_once(db, people, monkeypatch):
    case = make_case(db)

    class Crash(AuditWriter):
        def append(self, **kwargs):
            if kwargs.get("action") == "workflow.playbook_run":
                raise RuntimeError("process killed")
            return super().append(**kwargs)

    monkeypatch.setattr(engine_module, "AuditWriter", Crash)
    with pytest.raises(RuntimeError):
        run_workflow(db)
    assert rows(db, PlaybookRun) == [] and rows(db, ActionRun) == [] and rows(db, ApprovalRequest) == []
    assert {e.evidence_type for e in rows(db, CaseEvidence, CaseEvidence.case_id == case.id)} == {"alert"}
    assert all(e.processed_at is None for e in rows(db, DomainEvent))
    monkeypatch.setattr(engine_module, "AuditWriter", AuditWriter)
    run_workflow(db)
    run_workflow(db)
    assert len(rows(db, PlaybookRun)) == 2 and len(rows(db, ApprovalRequest)) == 1
    assert len(rows(db, CaseEvidence, CaseEvidence.evidence_type == "note")) == 1
    assert len({a.idempotency_key for a in rows(db, ActionRun)}) == len(rows(db, ActionRun)) == 4
    with db.read() as session:
        assert verify_chain(session).valid


# ----------------------------------------------------------------------------- 3. evidence and approvals


def test_verification_reports_changed_referenced_alert_fields(db, people):
    case = make_case(db)
    with db.write() as session:
        session.execute(text("DROP TRIGGER trg_alerts_immutable_fields"))
        session.execute(text("UPDATE alerts SET rule_description = 'benign maintenance'"))
    with db.read() as session:
        (check,) = verify_case_evidence(session, case.id)
    assert not check.valid and "rule_description" in check.problem


def test_final_decisions_cannot_be_repeated_or_changed(db, people):
    case = make_case(db, groups=QUIET_GROUPS)
    service = ApprovalService(db, clock=Clock())
    approved = service.request(people["alice"], case.id, "isolate_host", justification="beacon")
    rejected = service.request(people["alice"], case.id, "disable_account", justification="phish")
    service.decide(people["lead"], approved.id, approve=True, comment="via EDR")
    service.decide(people["lead"], rejected.id, approve=False, comment="no evidence")
    for request_id, approve in ((approved.id, False), (approved.id, True), (rejected.id, True)):
        with pytest.raises(CaseError) as error:
            service.decide(people["lead"], request_id, approve=approve, comment="again")
        assert error.value.code == "approval_not_pending"
    for statement in ("UPDATE approval_requests SET status = 'rejected' WHERE status = 'approved'",
                      "UPDATE approval_requests SET decision_comment = 'edited'",
                      "UPDATE approval_requests SET status = 'pending', decided_by_user_id = NULL, decided_at = NULL"):
        with pytest.raises(IntegrityError):
            with db.write() as session:
                session.execute(text(statement))
    assert [(r.status, r.decision_comment) for r in rows(db, ApprovalRequest)] == [
        ("approved", "via EDR"), ("rejected", "no evidence")]
    assert len(rows(db, CaseTask, CaseTask.origin == "approval")) == 1


def test_pending_request_fields_are_fixed(db, people):
    case = make_case(db, groups=QUIET_GROUPS)
    ApprovalService(db, clock=Clock()).request(people["alice"], case.id, "isolate_host", justification="beacon")
    for statement in ("UPDATE approval_requests SET action_name = 'run_command'",
                      "UPDATE approval_requests SET params_json = '{\"cmd\": \"x\"}'",
                      "UPDATE approval_requests SET expires_at = '2099-01-01T00:00:00.000000+00:00'"):
        with pytest.raises(IntegrityError):
            with db.write() as session:
                session.execute(text(statement))


def test_expired_and_self_approvals_are_refused(db, people):
    case = make_case(db, groups=QUIET_GROUPS)
    service = ApprovalService(db, clock=Clock())
    own = service.request(people["lead"], case.id, "isolate_host", justification="mine")
    with pytest.raises(CaseError) as error:
        service.decide(people["lead"], own.id, approve=True, comment="self")
    assert error.value.code == "separation_of_duties"
    late = ApprovalService(db, clock=Clock(NOW + timedelta(hours=SETTINGS.workflow.approval_expiry_hours, minutes=1)))
    with pytest.raises(CaseError) as error:
        late.decide(people["lead"], own.id, approve=False, comment="late")
    assert error.value.code == "approval_expired"
    other = service.request(people["alice"], case.id, "run_command", justification="triage")
    with pytest.raises(CaseError) as error:
        late.decide(people["lead"], other.id, approve=True, comment="late")
    assert error.value.code == "approval_expired"
    assert late.expire_pending() == 2
    with pytest.raises(CaseError) as error:
        late.decide(people["lead"], other.id, approve=True, comment="late")
    assert error.value.code == "approval_not_pending"
    assert {r.status for r in rows(db, ApprovalRequest)} == {"expired"}
    assert rows(db, CaseTask, CaseTask.origin == "approval") == []


def test_approval_creates_only_a_manual_task_and_triggers_no_automation(db, people):
    make_case(db)
    run_workflow(db)
    (request,) = rows(db, ApprovalRequest)
    actions_before = [(a.id, a.status) for a in rows(db, ActionRun)]
    ApprovalService(db, clock=Clock()).decide(people["lead"], request.id, approve=True, comment="block at edge")
    run_workflow(db)
    assert [(a.id, a.status) for a in rows(db, ActionRun)] == actions_before
    decided = rows(db, DomainEvent, DomainEvent.event_type == "approval.decided")
    assert len(decided) == 1 and decided[0].processed_at is not None
    assert rows(db, PlaybookRun, PlaybookRun.domain_event_id == decided[0].id) == []
    (task,) = rows(db, CaseTask, CaseTask.origin == "approval")
    assert (task.status, task.required, task.approval_request_id) == ("open", True, request.id)
    assert rows(db, ActionRun, ActionRun.action_name == "request_ip_block")[0].status == "approval_requested"


# ----------------------------------------------------------------------------- 4. migration round trip with data


# Downgrading to 0005 removes M5 and, since migration 0007, the M6 tables; everything else must be unchanged.
REMOVED_BY_DOWNGRADE = M5_TABLES + M6_TABLES


def _snapshot(db):
    with db.engine.connect() as connection:
        tables = [r[0] for r in connection.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        data = {t: connection.exec_driver_sql(f"SELECT * FROM {t} ORDER BY rowid").all()
                for t in tables if t not in REMOVED_BY_DOWNGRADE and t != "alembic_version"}
        schema = {r[0]: r[1] for r in connection.exec_driver_sql(
            "SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'index', 'trigger') AND sql IS NOT NULL")
            if not any(r[0] in (t, f"ix_{t}") or r[0].startswith((f"trg_{t}_", f"ix_{t}_")) for t in REMOVED_BY_DOWNGRADE)}
    return data, schema


def test_downgrade_and_upgrade_preserve_earlier_data_and_constraints(db, people):
    case = make_case(db)
    run_workflow(db)
    (request,) = rows(db, ApprovalRequest)
    ApprovalService(db, clock=Clock()).decide(people["lead"], request.id, approve=True, comment="ok")
    data, schema = _snapshot(db)
    checks = {t: inspect(db.engine).get_check_constraints(t) for t in ("cases", "alerts", "users", "case_transitions")}
    downgrade(db.engine, "0005_m4_cases")
    assert _snapshot(db) == (data, schema)
    with db.engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
        assert not ({t for t in M5_TABLES} & {r[0] for r in connection.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type = 'table'")})
    with db.read() as session:
        assert verify_chain(session).valid
    upgrade(db.engine)
    assert _snapshot(db) == (data, schema)
    assert {t: inspect(db.engine).get_check_constraints(t) for t in checks} == checks
    with db.engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar() == head_revision()
    assert rows(db, CaseEvidence) == [] and case.id is not None  # M5 data is removed by design on downgrade
