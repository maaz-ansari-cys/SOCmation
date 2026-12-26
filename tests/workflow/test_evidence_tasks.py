"""M5 evidence, timeline, entities, checklists and tasks (Requirements 13, 14)."""

from __future__ import annotations

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from socmation.audit.writer import verify_chain
from socmation.auth.principal import AuthorizationError
from socmation.cases.evidence import case_entities, case_timeline, verify_case_evidence
from socmation.cases.lifecycle import TransitionRejected
from socmation.cases.service import CaseError, CaseService
from socmation.cases.tasks import tasks_of
from socmation.persistence.models import Alert, AuditEvent, CaseEvidence, CaseTask
from tests.m4support import Clock
from tests.m5support import QUIET_GROUPS, SETTINGS, make_case


def service(db):
    return CaseService(db, clock=Clock(), checklists=SETTINGS.checklists)


def evidence(db, case_id):
    with db.read() as session:
        return session.execute(select(CaseEvidence).where(CaseEvidence.case_id == case_id).order_by(CaseEvidence.id)).scalars().all()


def tasks(db, case_id):
    with db.read() as session:
        return tasks_of(session, case_id)


def resolve(db, actor, case_id):
    svc = service(db)
    svc.assign(actor, case_id, actor.user_id, reason="mine")
    svc.transition(actor, case_id, "investigating", reason="looking")
    return svc.transition(actor, case_id, "resolved", reason="done", disposition="false_positive", summary="benign")


# ----------------------------------------------------------------------------- evidence (13.1-13.3)


def test_attached_alert_becomes_reference_evidence_and_verifies(db, people):
    case = make_case(db)
    (row,) = evidence(db, case.id)
    assert (row.evidence_type, row.source, row.created_by) == ("alert", "system", "system:case_engine")
    assert row.content_ref.startswith("alert:") and row.created_at is not None
    assert [c.valid for c in verify_case_evidence_db(db, case.id)] == [True]


def verify_case_evidence_db(db, case_id):
    with db.read() as session:
        return verify_case_evidence(session, case_id)


def test_analyst_evidence_types_are_limited_and_recorded_with_creator(db, people):
    case = make_case(db)
    svc = service(db)
    view = svc.add_evidence(people["alice"], case.id, "external_reference", "https://intel.example/ticket/7",
                            {"note": "vendor advisory"}, reason="context")
    row = evidence(db, case.id)[-1]
    assert (row.id, row.source, row.created_by, row.evidence_type) == (view.id, "analyst", "user:alice", "external_reference")
    for bad in ("alert", "enrichment"):
        with pytest.raises(CaseError) as error:
            svc.add_evidence(people["alice"], case.id, bad, "x", {}, reason="r")
        assert error.value.code == "invalid_evidence_type"
    with pytest.raises(CaseError):
        svc.add_evidence(people["alice"], case.id, "note", "  ", {}, reason="r")


def test_evidence_is_append_only(db, people):
    case = make_case(db)
    with pytest.raises(IntegrityError):
        with db.write() as session:
            session.execute(text("UPDATE case_evidence SET content_json = '{}' WHERE case_id = :c"), {"c": case.id})
    with pytest.raises(IntegrityError):
        with db.write() as session:
            session.execute(text("DELETE FROM case_evidence WHERE case_id = :c"), {"c": case.id})


def test_verification_detects_tampered_evidence_and_changed_alert(db, people):
    case = make_case(db)
    service(db).add_evidence(people["alice"], case.id, "note", "note:1", {"text": "original"}, reason="r")
    with db.write() as session:  # simulate tampering that bypasses the database protections
        session.execute(text("DROP TRIGGER trg_case_evidence_no_update"))
        session.execute(text("DROP TRIGGER trg_alerts_immutable_fields"))
        session.execute(text("UPDATE case_evidence SET content_json = '{\"text\": \"forged\"}' WHERE evidence_type = 'note'"))
        session.execute(text("UPDATE alerts SET raw_record = '{}'"))
    checks = verify_case_evidence_db(db, case.id)
    assert [c.valid for c in checks] == [False, False]
    assert "raw record" in checks[0].problem and "hash" in checks[1].problem


def test_entities_are_derived_from_attached_alerts(db, people):
    case = make_case(db, dst_user="root")
    with db.read() as session:
        entities = case_entities(session, case.id)
    assert entities["hosts"] == sorted({"x", "web-01", "10.0.0.5"})
    assert entities["source_addresses"] == ["203.0.113.9"] and entities["users"] == ["root"]
    assert "authentication_failures" in entities["rule_groups"] and len(entities["alerts"]) == 1


def test_timeline_is_chronological(db, people):
    case = make_case(db)
    svc = service(db)
    svc.add_evidence(people["alice"], case.id, "note", "n", {"text": "t"}, reason="r")
    svc.assign(people["alice"], case.id, people["alice"].user_id, reason="mine")
    with db.read() as session:
        items = case_timeline(session, case.id)
    keys = [(i["at"], {"transition": 0, "event": 1, "evidence": 2}[i["kind"]], i["id"]) for i in items]
    assert keys == sorted(keys) and {i["kind"] for i in items} == {"transition", "event", "evidence"}


def test_original_alert_record_is_unchanged_by_case_work(db, people):
    case = make_case(db)
    with db.read() as session:
        before = session.execute(select(Alert.raw_record, Alert.rule_groups_json)).all()
    service(db).add_evidence(people["alice"], case.id, "note", "n", {"text": "t"}, reason="r")
    with db.read() as session:
        assert session.execute(select(Alert.raw_record, Alert.rule_groups_json)).all() == before


# ----------------------------------------------------------------------------- checklists and tasks (14.1-14.3)


def test_checklist_matches_case_characteristics(db, people):
    brute = make_case(db, ns="a")
    quiet = make_case(db, ns="b", groups=QUIET_GROUPS)
    assert {t.template_id for t in tasks(db, brute.id)} == {"baseline", "authentication"}
    assert {t.template_id for t in tasks(db, quiet.id)} == {"baseline"}
    assert all(t.origin == "template" and t.status == "open" for t in tasks(db, brute.id))


def test_manual_case_gets_baseline_checklist(db, people):
    view = service(db).create_case(people["alice"], title="manual", priority="P3", reason="r")
    assert [t.template_id for t in tasks(db, view.id)] == ["baseline", "baseline"]


def test_completion_records_actor_and_time(db, people):
    case = make_case(db)
    task = tasks(db, case.id)[0]
    service(db).update_task(people["alice"], task.id, status="done", reason="checked")
    done = next(t for t in tasks(db, case.id) if t.id == task.id)
    assert (done.status, done.completed_by) == ("done", "user:alice") and done.completed_at is not None
    with pytest.raises(CaseError) as error:
        service(db).update_task(people["alice"], task.id, status="in_progress")
    assert error.value.code == "task_closed"


def test_resolve_is_rejected_while_required_tasks_are_open_and_reason_is_audited(db, people):
    case = make_case(db)
    alice = people["alice"]
    with pytest.raises(TransitionRejected) as error:
        resolve(db, alice, case.id)
    assert error.value.code == "required_tasks_incomplete"
    with db.read() as session:
        refusal = session.execute(select(AuditEvent).order_by(AuditEvent.id.desc())).scalars().first()
        assert (refusal.outcome, refusal.action) == ("rejected", "case.transition")
        assert "required_tasks_incomplete" in refusal.detail_json
    svc = service(db)
    for task in tasks(db, case.id):
        if task.required:
            svc.update_task(alice, task.id, status="done", reason="ok")
    assert svc.transition(alice, case.id, "resolved", reason="done", disposition="false_positive", summary="b").status == "resolved"
    with db.read() as session:
        assert verify_chain(session).valid


def test_cancelling_required_task_needs_lead_and_reason(db, people):
    case = make_case(db)
    required = next(t for t in tasks(db, case.id) if t.required)
    optional = next(t for t in tasks(db, case.id) if not t.required)
    svc = service(db)
    with pytest.raises(CaseError):
        svc.update_task(people["lead"], required.id, status="cancelled", reason=" ")
    with pytest.raises(AuthorizationError):
        svc.update_task(people["alice"], required.id, status="cancelled", reason="not needed")
    svc.update_task(people["alice"], optional.id, status="cancelled", reason="not needed")
    assert svc.update_task(people["lead"], required.id, status="cancelled", reason="not applicable").status == "cancelled"


def test_task_creation_and_assignment_respect_roles(db, people):
    case = make_case(db)
    svc = service(db)
    view = svc.create_task(people["alice"], case.id, "Pull VPN logs", required=True, assignee_id=people["alice"].user_id)
    with db.read() as session:
        task = session.get(CaseTask, view.id)
        assert (task.origin, task.assignee_id, task.required) == ("analyst", people["alice"].user_id, True)
    with pytest.raises(AuthorizationError):
        svc.update_task(people["alice"], view.id, assignee_id=people["bob"].user_id)
    svc.update_task(people["lead"], view.id, assignee_id=people["bob"].user_id)
    with pytest.raises(CaseError) as error:
        svc.update_task(people["lead"], view.id, status="done", expected_version=1)
    assert error.value.code == "version_conflict"
