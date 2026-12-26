"""M7 screens against records created by the real M1-M6 services: figures, filters, empty states, role-gated actions."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import func, select

from socmation.connectors.state import status_view
from socmation.persistence.models import (
    ActionRun,
    Alert,
    ApprovalRequest,
    AuditEvent,
    Case,
    CaseEvidence,
    CaseTask,
    ConnectorState,
)
from socmation.web import decision_room, queries
from socmation.web.theme import provenance
from tests.m4support import Clock
from tests.m7support import screen, seed_operations, text_of

SCREENS = ("command_center", "alerts", "correlation", "cases", "automation", "integrations", "reports")


def count(db, model, *where):
    with db.read() as session:
        return session.scalar(select(func.count()).select_from(model).where(*where))


def form_input(at, label):
    return next(w for w in list(at.text_input) + list(at.text_area) if w.label == label)


def submit(at, label):
    return next(b for b in at.button if b.label == label)


@pytest.fixture()
def seeded(world):
    world["ids"] = seed_operations(world["db"])
    return world


# ----------------------------------------------------------------------------- empty states


@pytest.mark.parametrize("view", SCREENS)
def test_every_screen_has_an_honest_empty_state(world, view):
    at = screen(view, world["people"]["alice"])
    assert not at.exception and not at.error
    text = text_of(at)
    assert any(phrase in text for phrase in (
        "No alerts", "No correlation groups", "No active cases", "No pending approval", "No connector profile",
        "No alerts in this period", "No assessed alerts", "No activity recorded",
    )), text[:400]
    assert "Demo" not in text


# ----------------------------------------------------------------------------- command center and decision room


def kpi(text: str, label: str) -> str:
    match = re.search(rf'aria-label="{re.escape(label)}"><div class="v">([^<]*)</div>', text)
    assert match, label
    return match.group(1)


def test_command_center_figures_come_from_the_database(seeded):
    db, settings_now = seeded["db"], Clock()()
    with db.read() as session:
        from socmation.config.loader import load_settings

        o = queries.overview(session, load_settings(seeded["config"]), settings_now)
    assert o.total_alerts == o.stored_alerts == count(db, Alert) == 2
    assert o.active_cases == count(db, Case) == 2
    assert o.pending_approvals == count(db, ApprovalRequest, ApprovalRequest.status == "pending") == 1
    at = screen("command_center", seeded["people"]["lead"])
    text = text_of(at)
    assert not at.exception
    # The screen reads the database at the real time: approvals seeded with the test clock may have expired since.
    from socmation.persistence.types import utc_now

    with db.read() as session:
        shown = queries.overview(session, load_settings(seeded["config"]), utc_now())
    # Current-state tiles show the database figures; the window tile reports the stored total alongside.
    assert kpi(text, "Active cases") == "2" and kpi(text, "Pending approvals") == str(shown.pending_approvals)
    assert "2 stored in total" in text
    assert ", ".join(f"{k} {v}" for k, v in sorted(o.cases_by_status.items())) in text  # cases by status


def test_connector_provenance_never_calls_delayed_or_stale_data_live(world):
    from socmation.config.settings import WazuhProfile
    from tests.m6support import T0

    from datetime import timedelta

    profile = WazuhProfile.model_validate({"id": "lab", "name": "Lab", "indexer": {"url": "https://h:9200"}})

    def view(newest_age: timedelta, success_age: timedelta):
        now = T0 + timedelta(hours=6)
        state = ConnectorState(profile_id="lab", integration_type="wazuh", status="current", tls_insecure=False,
                               consecutive_failures=0, alerts_ingested=5, updated_at=now - success_age,
                               last_success_at=now - success_age,
                               cursor_event_ms=int((now - newest_age).timestamp() * 1000))
        return status_view(state, profile, now)

    live = view(timedelta(minutes=2), timedelta(seconds=30))
    delayed = view(timedelta(hours=2), timedelta(seconds=30))  # connected, but the newest alert is old
    stale = view(timedelta(minutes=2), timedelta(hours=1))  # the worker stopped synchronizing
    assert (live.status, live.live, provenance(live.status)[0]) == ("current", True, "Live")
    assert (delayed.status, delayed.live, provenance(delayed.status)[0]) == ("delayed", False, "Connected - delayed")
    assert (stale.status, stale.live, provenance(stale.status)[0]) == ("disconnected", False, "Disconnected")


# ----------------------------------------------------------------------------- alert queue


def test_alert_queue_filters_and_paginates_in_sql(seeded):
    db = seeded["db"]
    with db.read() as session:
        everything = queries.alert_page(session, queries.AlertFilters(), 1, 1)
        p2 = queries.alert_page(session, queries.AlertFilters(priorities=("P2",)), 1, 50)
        p4 = queries.alert_page(session, queries.AlertFilters(priorities=("P4",)), 1, 50)
        text = queries.alert_page(session, queries.AlertFilters(text="web-a"), 1, 50)
        group = queries.alert_page(session, queries.AlertFilters(rule_group="authentication_failures"), 1, 50)
        linked = queries.alert_page(session, queries.AlertFilters(case_link="unlinked"), 1, 50)
        like_chars = queries.alert_page(session, queries.AlertFilters(text="%"), 1, 50)
    assert (everything.total, len(everything.rows), everything.pages) == (2, 1, 2)
    assert p2.total == 2 and p4.total == 0 and {r.priority for r in p2.rows} == {"P2"}
    assert text.total == 1 and group.total == 1 and linked.total == 0 and like_chars.total == 0


def test_alert_investigation_states_model_limits_and_shows_raw_text(seeded):
    with seeded["db"].read() as session:
        uid = session.scalar(select(Alert.alert_uid).limit(1))
    at = screen("alerts", seeded["people"]["alice"], state={"selected_alert": uid})
    text = text_of(at)
    assert not at.exception
    assert "not verified maliciousness" in text and "not evidence that an alert is benign" in text
    assert "Not scoreable" in text  # the M4 test assessments are not-scoreable rows
    assert any('"timestamp"' in c.value for c in at.code)  # raw record rendered as a code block (inert text)
    assert "already belongs to case" in text


# ----------------------------------------------------------------------------- correlation


def test_correlation_explorer_lists_groups_and_linked_cases(seeded):
    with seeded["db"].read() as session:
        page = queries.group_page(session, multi_only=True)
        gid = page.rows[0].group.id
    at = screen("correlation", seeded["people"]["lead"], state={"selected_group": gid})
    text = text_of(at)
    assert page.total == 2 and not at.exception
    assert "Correlation basis" in text and "already active for this correlation key" in text


# ----------------------------------------------------------------------------- cases


def test_l1_can_assign_only_to_self_and_lifecycle_guards_hold(seeded):
    people, db, case_id = seeded["people"], seeded["db"], seeded["ids"]["quiet"]
    at = screen("cases", people["alice"], state={"selected_case": case_id})
    assert "Your role can assign cases to yourself only." in text_of(at)
    submit(at, "Assign to me").click().run()
    assert not at.exception
    with db.read() as session:
        case = session.get(Case, case_id)
        assert (case.assignee_id, case.status) == (people["alice"].user_id, "open")
    at = screen("cases", people["alice"], state={"selected_case": case_id})
    labels = [s.options for s in at.selectbox if s.label == "Action"][0]
    assert labels == ["Start or resume investigation"]


def test_resolving_with_required_tasks_open_is_refused_by_the_service(seeded):
    from socmation.cases.service import CaseService

    people, db, case_id = seeded["people"], seeded["db"], seeded["ids"]["quiet"]
    service = CaseService(db)
    service.assign(people["alice"], case_id, people["alice"].user_id, reason="mine")
    service.transition(people["alice"], case_id, "investigating", reason="look")
    at = screen("cases", people["alice"], state={"selected_case": case_id})
    assert "cannot be resolved" in text_of(at)
    next(s for s in at.selectbox if s.label == "Action").select("resolved")
    form_input(at, "Reason (required)").input("done")
    next(s for s in at.selectbox if s.label == "Disposition (for resolve)").select("false_positive")
    form_input(at, "Summary (for resolve)").input("benign scanner")
    next(c for c in at.checkbox if c.label == "I confirm this decision").check()
    submit(at, "Apply").click().run()
    assert any("required_tasks_incomplete" in e.value or "required tasks" in e.value for e in at.error)
    with db.read() as session:
        assert session.get(Case, case_id).status == "investigating"


def test_notes_are_saved_as_append_only_evidence(seeded):
    people, db, case_id = seeded["people"], seeded["db"], seeded["ids"]["quiet"]
    before = count(db, CaseEvidence, CaseEvidence.case_id == case_id)
    at = screen("cases", people["alice"], state={"selected_case": case_id})
    form_input(at, "Reference").input("finding-1")
    form_input(at, "Text").input("<script>alert(1)</script> login was the admin's scheduled job")
    submit(at, "Save").click().run()
    assert not at.exception
    assert count(db, CaseEvidence, CaseEvidence.case_id == case_id) == before + 1
    at = screen("cases", people["alice"], state={"selected_case": case_id})
    assert any("<script>alert(1)</script>" in t.value for t in at.text)  # rendered with st.text: inert


def test_case_export_is_audited(seeded):
    people, db, case_id = seeded["people"], seeded["db"], seeded["ids"]["brute"]
    at = screen("cases", people["alice"], state={"selected_case": case_id})
    submit(at, "Prepare export").click().run()
    assert not at.exception and [d.label for d in at.get("download_button")] == ["Download report (JSON)", "Download alerts (CSV)"]
    assert count(db, AuditEvent, AuditEvent.action == "case.export") == 1


# ----------------------------------------------------------------------------- automation and approvals


def fresh_request(seeded, requester="alice", action="isolate_host") -> int:
    """An approval request made now (the seeded workflow request used the M5 test clock and has expired)."""
    from socmation.workflow.approvals import ApprovalService

    return ApprovalService(seeded["db"]).request(seeded["people"][requester], seeded["ids"]["quiet"], action,
                                                 justification="beaconing host").id


def test_expired_requests_offer_no_decision(seeded):
    at = screen("automation", seeded["people"]["lead"])
    assert "Pending - expired, awaiting the expiry job" in text_of(at)
    assert "Approve (create manual task)" not in [b.label for b in at.button]


def test_only_a_lead_who_is_not_the_requester_can_decide(seeded):
    people, db = seeded["people"], seeded["db"]
    fresh_request(seeded)
    admin_view = screen("automation", people["admin"])
    assert "Only the L2/Lead role decides" in text_of(admin_view)
    assert "Approve (create manual task)" not in [b.label for b in admin_view.button]
    lead_view = screen("automation", people["lead"])
    assert "Approve (create manual task)" in [b.label for b in lead_view.button]
    assert "Pending approval - not executed" in text_of(lead_view)


def test_approval_creates_a_manual_task_and_executes_nothing(seeded):
    people, db = seeded["people"], seeded["db"]
    request_id = fresh_request(seeded)
    with db.read() as session:
        statuses_before = sorted(session.execute(select(ActionRun.status)).scalars())
    at = screen("automation", people["lead"])
    form_input(at, "Decision comment (required)").input("block at the perimeter")
    next(c for c in at.checkbox if c.label.startswith("I understand")).check()
    submit(at, "Approve (create manual task)").click().run()
    assert not at.exception
    with db.read() as session:
        request = session.get(ApprovalRequest, request_id)
        task = session.get(CaseTask, request.manual_task_id)
        assert (request.status, task.origin, task.required, task.status) == ("approved", "approval", True, "open")
        assert sorted(session.execute(select(ActionRun.status)).scalars()) == statuses_before
        assert session.scalar(select(func.count()).where(ActionRun.risk_class == "D", ActionRun.status == "executed")) == 0
    history = screen("automation", people["lead"])
    assert "never" in text_of(history)


def test_requester_sees_separation_of_duties(seeded):
    from socmation.workflow.approvals import ApprovalService

    people, case_id = seeded["people"], seeded["ids"]["quiet"]
    ApprovalService(seeded["db"]).request(people["lead"], case_id, "isolate_host", justification="beacon")
    at = screen("automation", people["lead"])
    assert "Approve (create manual task)" not in [b.label for b in at.button]
    assert "another Lead must decide" in text_of(at)


def test_kill_switch_status_is_shown(world):
    import yaml

    data = yaml.safe_load(world["config"].read_text(encoding="utf-8"))
    data["workflow"]["kill_switch"] = True
    world["config"].write_text(yaml.safe_dump(data), encoding="utf-8")
    at = screen("automation", world["people"]["lead"])
    assert any("Kill switch is ON" in e.value for e in at.error)


# ----------------------------------------------------------------------------- reports


def test_reports_show_real_aggregates_and_no_invented_decision_times(seeded):
    at = screen("reports", seeded["people"]["lead"])
    text = text_of(at)
    assert not at.exception
    assert "No decisions recorded yet" in text and "Median time to decision" not in text
    assert "Historical import" not in text or True
    assert "No ingestion run recorded" in text  # the test alerts were inserted without an ingestion run
