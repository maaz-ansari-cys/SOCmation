"""Command Center reporting window, manual refresh, and the on-demand "Check for new logs" synchronization."""

from __future__ import annotations

import re
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import func, select

from socmation.auth.principal import AuthorizationError, Principal
from socmation.config.loader import load_settings
from socmation.connectors.state import acquire_lease
from socmation.connectors.sync import IndexerSync
from socmation.persistence.models import Alert, AlertAssessment, AlertGroup, AuditEvent, ConnectorState
from socmation.persistence.types import utc_now
from socmation.web import queries
from socmation.web.sync_check import SyncCheckRefused, SyncChecks, describe
from socmation.web.views import command_center
from tests.m3support import T0 as M3_T0
from tests.m3support import insert, wazuh_alert
from tests.m4support import assess
from tests.m6support import PASSWORD, FakeIndexer, manager_rootcheck, profile, secrets
from tests.m6support import T0 as M6_T0
from tests.m7support import screen, seed_operations, text_of, write_config

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def at_time(db, doc: str, moment: datetime | None, *, ingested_at: datetime | None = None, priority=None,
            scored: bool | None = None) -> str:
    """Store one alert whose event time is ``moment`` (None: no event timestamp) through the alert repository."""
    seconds = None if moment is None else (moment - M3_T0).total_seconds()
    uid = insert(db, wazuh_alert(doc, seconds=seconds, agent_id=doc), ingested_at=ingested_at or NOW)[doc]
    if scored is not None:
        with db.write() as session:
            session.add(AlertAssessment(
                alert_uid=uid, model_set_id="m" * 64, priority_config_version="p" * 64, assessed_at=NOW,
                scoring_status="scored", primary_model="logistic_regression", coverage=5, in_distribution=scored,
                models_agree=True, score_spread=0.1, wazuh_severity=5, priority=priority or "P3", priority_points=1.0,
                priority_breakdown_json="{}", queue="triage_review"))
    elif priority is not None:
        assess(db, uid, priority)  # not scoreable
    return uid


@pytest.fixture()
def spread(world):
    """Alerts at known distances before NOW, including the exact 24-hour boundary and ingest-time-only alerts."""
    db = world["db"]
    at_time(db, "h1", NOW - timedelta(hours=1), priority="P1", scored=True)
    at_time(db, "h23", NOW - timedelta(hours=23, minutes=59), priority="P2", scored=False)
    at_time(db, "edge24", NOW - timedelta(hours=24), priority="P4")  # exactly on the boundary: inside
    at_time(db, "ingest2h", None, ingested_at=NOW - timedelta(hours=2))  # no event time: ingest time is used
    at_time(db, "past24", NOW - timedelta(hours=24, seconds=1), priority="P3", scored=True)
    at_time(db, "d3", NOW - timedelta(days=3))
    at_time(db, "d8", NOW - timedelta(days=8), priority="P2", scored=True)
    at_time(db, "ingest10d", None, ingested_at=NOW - timedelta(days=10))
    at_time(db, "d29", NOW - timedelta(days=29), priority="P1")
    at_time(db, "d31", NOW - timedelta(days=31), priority="P1", scored=False)
    return world


def overview(db, config, since):
    with db.read() as session:
        return queries.overview(session, load_settings(config), NOW, since=since)


# ----------------------------------------------------------------------------- window boundaries and denominators


def test_window_starts_are_exact_and_default_to_24_hours():
    assert queries.DEFAULT_WINDOW == "24h"
    assert [label for label, _ in queries.DASHBOARD_WINDOWS.values()] == ["Last 24 hours", "Last 7 days", "Last 30 days"]
    assert queries.window_start(NOW, "24h") == NOW - timedelta(hours=24)
    assert queries.window_start(NOW, "7d") == NOW - timedelta(days=7)
    assert queries.window_start(NOW, "30d") == NOW - timedelta(days=30)
    assert queries.window_start(NOW, "bogus") == NOW - timedelta(hours=24)
    assert queries.window_start(NOW, "24h").tzinfo is not None


@pytest.mark.parametrize("key, expected", [("24h", 4), ("7d", 6), ("30d", 9)])
def test_window_counts_alerts_by_event_time_or_ingest_time(spread, key, expected):
    o = overview(spread["db"], spread["config"], queries.window_start(NOW, key))
    assert o.total_alerts == expected
    assert o.stored_alerts == 10 and o.window_start == queries.window_start(NOW, key)


@pytest.mark.parametrize("key", ["24h", "7d", "30d", None])
def test_chart_totals_and_kpi_denominators_use_the_same_window(spread, key):
    since = None if key is None else queries.window_start(NOW, key)
    o = overview(spread["db"], spread["config"], since)
    assert sum(o.priority.values()) == o.assessed == o.in_distribution + o.out_of_distribution + o.not_scoreable
    assert o.assessed + o.unassessed == o.total_alerts
    assert o.scored == o.in_distribution + o.out_of_distribution
    assert o.correlated <= o.total_alerts and o.duplicates <= o.total_alerts


def test_24_hour_window_contents(spread):
    o = overview(spread["db"], spread["config"], queries.window_start(NOW, "24h"))
    # h1 (P1, in distribution), h23 (P2, out of distribution), edge24 (P4, not scoreable), ingest2h (not assessed)
    assert o.priority == {"P1": 1, "P2": 1, "P4": 1}
    assert (o.assessed, o.unassessed, o.in_distribution, o.out_of_distribution, o.not_scoreable) == (3, 1, 1, 1, 1)


def test_without_a_window_every_stored_alert_counts(spread):
    o = overview(spread["db"], spread["config"], None)
    assert o.total_alerts == o.stored_alerts == 10 and o.window_start is None
    with spread["db"].read() as session:
        assert o.groups == session.scalar(select(func.count()).select_from(AlertGroup))


def test_current_state_figures_are_not_windowed(world):
    seed_operations(world["db"])  # cases, approvals and workflow events from the real M4/M5 services
    every = overview(world["db"], world["config"], None)
    empty = overview(world["db"], world["config"], NOW + timedelta(days=365))  # a window with no alerts in it
    assert empty.total_alerts == 0 and empty.assessed == 0 and sum(empty.priority.values()) == 0
    assert every.total_alerts > 0 and empty.stored_alerts == every.total_alerts
    for name in ("awaiting_triage", "active_cases", "cases_by_status", "active_by_priority", "pending_approvals",
                 "open_manual_tasks", "workflow_backlog", "newest_alert_at"):
        assert getattr(empty, name) == getattr(every, name), name
    assert every.active_cases == 2


# ----------------------------------------------------------------------------- the screen

def kpi(at, label: str) -> str:
    match = re.search(rf'aria-label="{re.escape(label)}"><div class="v">([^<]*)</div>', text_of(at))
    assert match, label
    return match.group(1)


@pytest.fixture()
def recent(world):
    """Alerts relative to the real clock (the screen uses it): 1 hour, 3 days and 20 days old."""
    now = utc_now()
    for doc, age in (("r1h", timedelta(hours=1)), ("r3d", timedelta(days=3)), ("r20d", timedelta(days=20))):
        at_time(world["db"], doc, now - age)
    return world


def test_screen_defaults_to_24_hours_and_applies_each_window(recent):
    at = screen("command_center", recent["people"]["lead"])
    assert not at.exception
    picker = at.selectbox(key="cc_window_select")
    assert picker.value == "24h" and picker.options == ["Last 24 hours", "Last 7 days", "Last 30 days"]
    text = text_of(at)
    assert "Reporting window: Last 24 hours" in text and "UTC" in text
    assert "In the reporting window (Last 24 hours)" in text and "Current state (not filtered by time)" in text
    assert kpi(at, "Alerts in window") == "1"
    for key, expected in (("7d", "2"), ("30d", "3"), ("24h", "1")):
        at = picker.select(key).run()
        picker = at.selectbox(key="cc_window_select")
        assert not at.exception and kpi(at, "Alerts in window") == expected
        assert f"Reporting window: {queries.DASHBOARD_WINDOWS[key][0]}" in text_of(at)
    assert at.session_state[command_center.WINDOW_KEY] == "24h"
    # the existing sections are all still there
    for section in ("Priority distribution", "Model coverage", "Processing path", "Recent activity", "Telemetry sources"):
        assert section in [s.value for s in at.subheader]


def test_refresh_rereads_the_database(recent):
    at = screen("command_center", recent["people"]["lead"])
    assert kpi(at, "Alerts in window") == "1"
    at_time(recent["db"], "fresh", utc_now() - timedelta(minutes=5))
    at = at.button(key="cc_refresh").click().run()
    assert not at.exception and kpi(at, "Alerts in window") == "2"
    assert any("refreshed" in t.value for t in at.toast)
    assert at.selectbox(key="cc_window_select").value == "24h"  # the chosen window survives a refresh


def test_check_button_is_disabled_without_a_connector_profile(world):
    at = screen("command_center", world["people"]["lead"])
    assert at.button(key="cc_check").disabled and not at.exception


# ----------------------------------------------------------------------------- on-demand synchronization


def lab_settings(world):
    write_config(world["tmp"], world["db"].path, connectors=[profile().model_dump(mode="json")])
    return load_settings(world["config"])


def recent_docs(fake: FakeIndexer, *ages: timedelta) -> None:
    now = utc_now()
    for age in ages:
        fake.add(manager_rootcheck((now - age - M6_T0).total_seconds()))


def state_of(db) -> ConnectorState:
    with db.read() as session:
        return session.get(ConnectorState, "lab")


def run_check(world, fake, *, transport=None, resolver=None, principal=None):
    settings = lab_settings(world)
    resolver = resolver or secrets()[0]
    job, started = SyncChecks().start(world["db"], settings, settings.connectors[0], principal or world["people"]["alice"],
                                      secrets=resolver, transport=transport or fake.transport, background=False)
    assert started and not job.running
    return job


def test_check_stores_new_alerts_with_the_existing_sync_and_moves_the_cursor_forward(world):
    fake = FakeIndexer()
    recent_docs(fake, timedelta(hours=2), timedelta(hours=1))
    job = run_check(world, fake)
    assert job.result.outcome == "synced" and job.result.accepted == 2
    outcome = describe(job, utc_now())
    assert outcome.tone == "ok" and "reachable; 2 new alert(s) received" in outcome.headline
    state = state_of(world["db"])
    first_cursor = (state.cursor_event_ms, state.cursor_doc_id)
    assert state.lease_owner is None and state.consecutive_failures == 0 and state.last_success_at is not None
    assert first_cursor[1] == fake.docs[-1][1]
    assert {m for m, _, _ in fake.requests} == {"POST"} and all(p.endswith("/_search") for _, p, _ in fake.requests)
    # the same check again: nothing new, replays are recognised, the cursor does not move
    job = run_check(world, fake)
    assert job.result.accepted == 0 and "no new alerts" in describe(job, utc_now()).headline
    assert (state_of(world["db"]).cursor_event_ms, state_of(world["db"]).cursor_doc_id) == first_cursor
    with world["db"].read() as session:
        assert session.scalar(select(func.count()).select_from(Alert)) == 2
        audits = session.execute(select(AuditEvent).where(AuditEvent.action == "connector.sync_check")).scalars().all()
    assert [a.actor for a in audits] == ["user:alice", "user:alice"] and {a.outcome for a in audits} == {"success"}


def test_check_reports_already_running_when_the_worker_holds_the_lease(world):
    fake = FakeIndexer()
    recent_docs(fake, timedelta(hours=1))
    with world["db"].write() as session:
        assert acquire_lease(session, "lab", "worker-host:1:abc", now=utc_now(), lease_seconds=300)
    job = run_check(world, fake)
    assert job.result.outcome == "skipped_lease"
    outcome = describe(job, utc_now())
    assert outcome.tone == "warn" and "already running" in outcome.headline
    assert fake.requests == []  # the Indexer was never contacted
    state = state_of(world["db"])
    assert state.lease_owner == "worker-host:1:abc" and state.cursor_doc_id is None


def test_a_second_check_while_one_runs_is_not_started_and_the_worker_is_locked_out(world):
    fake = FakeIndexer()
    recent_docs(fake, timedelta(hours=1))
    entered, gate = threading.Event(), threading.Event()

    def slow(request: httpx.Request) -> httpx.Response:
        entered.set()
        gate.wait(10)
        return fake.handle(request)

    settings = lab_settings(world)
    checks, resolver, registry = SyncChecks(), *secrets()
    lab = settings.connectors[0]
    job, started = checks.start(world["db"], settings, lab, world["people"]["lead"], secrets=resolver,
                                transport=httpx.MockTransport(slow))
    try:
        assert started and entered.wait(10) and job.running
        assert "checking for new logs" in describe(job, utc_now()).headline
        again, started_again = checks.start(world["db"], settings, lab, world["people"]["alice"], secrets=resolver,
                                            transport=fake.transport)
        assert again is job and not started_again
        worker = IndexerSync(world["db"], lab, secrets=resolver, registry=registry, transport=fake.transport,
                             owner="worker-host:2:def").run()
        assert worker.outcome == "skipped_lease"  # the scheduled worker does not overlap the check either
    finally:
        gate.set()
    deadline = time.monotonic() + 10
    while job.running and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not job.running and job.result.outcome == "synced" and job.result.accepted == 1
    assert state_of(world["db"]).lease_owner is None
    assert sum(1 for m, _, _ in fake.requests if m == "POST") == 1  # one search page, from the one running check


@pytest.mark.parametrize("failure, status, words", [
    ("timeout", "disconnected", "Not reachable"),
    ("auth", "auth_failed", "authentication or read permission failed"),
    ("bad", "config_error", "Configuration or response problem"),
])
def test_check_failures_are_reported_distinctly_and_keep_the_cursor(world, failure, status, words):
    fake = FakeIndexer()
    recent_docs(fake, timedelta(hours=1))
    resolver = None
    if failure == "timeout":
        fake.fail_next = [httpx.ConnectTimeout("timed out")]
    elif failure == "auth":
        resolver = secrets(WAZUH_INDEXER_PASSWORD="wrong-password-123")[0]
    else:
        fake.drop_sort = True
    job = run_check(world, fake, resolver=resolver)
    assert job.result.outcome == "failed" and job.result.status == status
    outcome = describe(job, utc_now())
    assert outcome.tone == "bad" and words in outcome.headline and "reachable;" not in outcome.headline
    assert "cursor is unchanged" in outcome.detail
    assert PASSWORD not in outcome.detail and "wrong-password-123" not in outcome.detail
    state = state_of(world["db"])
    assert state.cursor_doc_id is None and state.consecutive_failures == 1 and state.lease_owner is None
    with world["db"].read() as session:
        assert session.scalar(select(func.count()).select_from(Alert)) == 0
        audit = session.execute(select(AuditEvent).where(AuditEvent.action == "connector.sync_check")).scalar_one()
    assert audit.outcome == "rejected"


def test_check_refuses_insecure_tls_and_non_analyst_principals(world):
    settings = lab_settings(world)
    insecure = profile(tls={"verify": False})
    assert insecure.indexer.tls.verify is False
    with pytest.raises(SyncCheckRefused):
        SyncChecks().start(world["db"], settings, insecure, world["people"]["lead"], background=False)
    with pytest.raises(AuthorizationError):
        SyncChecks().start(world["db"], settings, settings.connectors[0], Principal("system", "system"), background=False)


def test_check_from_the_screen_shows_the_result_and_refreshes_the_figures(world, monkeypatch):
    fake = FakeIndexer()
    recent_docs(fake, timedelta(minutes=30))
    lab_settings(world)
    resolver = secrets()[0]

    class Checks(SyncChecks):
        def start(self, *args, **kwargs):
            return super().start(*args, secrets=resolver, transport=fake.transport, background=False, **kwargs)

    checks = Checks()
    monkeypatch.setattr(command_center, "sync_checks", lambda: checks)
    at = screen("command_center", world["people"]["alice"])
    assert not at.exception and not at.button(key="cc_check").disabled
    assert kpi(at, "Alerts in window") == "0"
    at = at.button(key="cc_check").click().run()
    assert not at.exception
    text = text_of(at)
    assert "Lab Wazuh: reachable; 1 new alert(s) received" in text
    assert "Last successful synchronization: 20" in text and "Newest alert: 20" in text
    assert kpi(at, "Alerts in window") == "1"
    assert PASSWORD not in text
