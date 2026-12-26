"""A. Command Center: database-backed operational figures in a dashboard layout (Wazuh-style colour use)."""

from __future__ import annotations

from datetime import timedelta

import streamlit as st

from socmation.auth.principal import AuthorizationError
from socmation.connectors.state import get_state, status_view
from socmation.web import queries
from socmation.web.context import Context
from socmation.web.sync_check import SyncCheckRefused, SyncChecks, check_profiles, describe
from socmation.web.theme import (
    ML_NOTICE,
    OOD_NOTICE,
    ago,
    donut_chart,
    esc,
    fmt_time,
    kpi_html,
    note_html,
    palette,
    pill,
    priority_bar_html,
    provenance,
    share,
    steps_html,
    timeline_html,
)
from socmation.web.views.common import go, header

ACTION_LABELS = {
    "case.create": "created a case", "case.transition": "changed case status", "case.assign": "assigned a case",
    "case.attach_alert": "attached an alert", "case.merge": "merged cases", "case.set_priority": "changed priority",
    "evidence.add": "added evidence", "task.create": "created a task", "task.update": "updated a task",
    "approval.request": "requested approval", "approval.decide": "decided an approval", "approval.expire": "expired an approval",
    "auth.login": "signed in", "user.create": "created a user", "user.set_active": "changed a user's access",
    "workflow.playbook_run": "ran a playbook", "case.export": "exported a case", "ingest.upload": "imported a file",
    "connector.sync_check": "checked Wazuh for new logs",
}
# Dot colour per audit action family in the activity timeline.
ACTION_TONE = {"auth": "info", "case": "teal", "evidence": "teal", "task": "teal", "approval": "amber", "user": "ml",
               "workflow": "primary", "ingest": "info", "connector": "info"}

WINDOW_KEY = "cc_window"  # the chosen reporting window, kept across screens (the widget key is separate)
SEEN_KEY = "_cc_checks_seen"  # check ids whose completion this session has already refreshed the dashboard for
CHECK_POLL_SECONDS = 2
CHECK_SHOWN_FOR = timedelta(minutes=15)


@st.cache_resource(show_spinner=False)
def sync_checks() -> SyncChecks:
    """One registry per web process, shared by all browser sessions (so a second click anywhere is detected)."""
    return SyncChecks()


def connector_views(ctx: Context, session):
    now = ctx.now()
    return [status_view(get_state(session, p.id), p, now) for p in ctx.settings.connectors]


def headline_status(views) -> str | None:
    """The best-placed connector's status; ``current`` only if some profile is really live."""
    if not views:
        return None
    order = ["current", "delayed", "no_data", "connecting", "pending_first_sync", "disconnected", "auth_failed",
             "tls_error", "config_error", "error", "disabled", "not_configured"]
    return min((v.status for v in views), key=lambda s: order.index(s) if s in order else len(order))


def activity_items(events, now) -> list[dict]:
    items = []
    for e in events:
        verb = ACTION_LABELS.get(e.action, e.action)
        target = f" {e.target_type} {e.target_id}" if e.target_id else ""
        outcome = "" if e.outcome == "success" else f" ({e.outcome})"
        tone = "bad" if outcome else ACTION_TONE.get(e.action.split(".")[0], "neutral")
        items.append({"when": ago(e.created_at, now), "text": f"{e.actor} {verb}{target}{outcome}", "tone": tone})
    return items


def window_label(key: str) -> str:
    return queries.DASHBOARD_WINDOWS[key][0]


def toolbar(ctx: Context) -> tuple[str, list[tuple[str, str]]]:
    """Reporting window, Refresh and Check for new logs. Returns (window key, notices for this run)."""
    keys = list(queries.DASHBOARD_WINDOWS)
    current = st.session_state.get(WINDOW_KEY)
    if current not in keys:
        current = queries.DEFAULT_WINDOW
    notices: list[tuple[str, str]] = []
    pick, refresh, check = st.columns([2.2, 1, 1.4], vertical_alignment="bottom")
    window = pick.selectbox("Reporting window", keys, index=keys.index(current), format_func=window_label,
                            key="cc_window_select", help="Applies to the alert figures and charts marked as in the "
                            "reporting window. Current-state figures are never filtered by time.")
    st.session_state[WINDOW_KEY] = window
    # A click reruns this script; every figure below is then read from the database again (nothing is cached).
    if refresh.button("Refresh", key="cc_refresh", icon=":material/refresh:", width="stretch",
                      help="Read every figure from the database again"):
        st.toast("Dashboard refreshed from the database.")
    profiles = check_profiles(ctx.settings)
    if check.button("Check for new logs", key="cc_check", icon=":material/sync:", width="stretch",
                    disabled=not profiles or ctx.principal is None,
                    help="Run one Wazuh synchronization now (the worker's own service and lease)" if profiles
                    else "No enabled Wazuh connector profile is configured"):
        checks = sync_checks()
        for profile in profiles:
            try:
                job, started = checks.start(ctx.database, ctx.settings, profile, ctx.require_principal())
            except (SyncCheckRefused, AuthorizationError, PermissionError) as error:
                notices.append(("bad", f"Not started: {error}"))
                continue
            if not started:
                notices.append(("warn", f"{profile.name}: a check is already running (started "
                                        f"{ago(job.started_at, ctx.now())} by {job.requested_by}); no second one was started."))
    return window, notices


def check_panel(ctx: Context, notices: list[tuple[str, str]]) -> None:
    """Result of the latest on-demand checks. Polls only the in-memory registry while a check runs, then
    reruns the whole page once so the dashboard shows the synchronized data."""
    for tone, text in notices:
        st.html(note_html(text, tone))
    checks = sync_checks()
    now = ctx.now()
    jobs = [j for j in (checks.get(p.id) for p in check_profiles(ctx.settings))
            if j is not None and (j.running or now - j.started_at <= CHECK_SHOWN_FOR)]
    if not jobs:
        return
    running = any(j.running for j in jobs)
    seen = st.session_state.setdefault(SEEN_KEY, set())
    if not running:
        seen.update(j.id for j in jobs)  # this run reads the dashboard after they finished

    def body() -> None:
        current = [checks.get(j.profile_id) or j for j in jobs]
        moment = ctx.now()
        profiles = {p.id: p for p in ctx.settings.connectors}
        for job in current:
            outcome = describe(job, moment)
            facts = ""
            if not job.running and job.profile_id in profiles:
                with ctx.database.read() as session:
                    view = status_view(get_state(session, job.profile_id), profiles[job.profile_id], moment)
                facts = (f" Last successful synchronization: {fmt_time(view.last_success_at)}. "
                         f"Newest alert: {fmt_time(view.newest_alert_at)}. "
                         f"Checked {ago(job.finished_at, moment)} by {job.requested_by}.")
            st.html(note_html(f"{outcome.detail or ''}{facts}".strip(), outcome.tone, outcome.headline))
        finished = [j for j in current if not j.running and j.id not in seen]
        if finished:
            seen.update(j.id for j in finished)
            st.rerun(scope="app")

    st.fragment(body, run_every=CHECK_POLL_SECONDS if running else None)()


def render(ctx: Context) -> None:
    header("Command Center", "Operational overview. Every figure is read from the SOCmation database.")
    window, notices = toolbar(ctx)
    check_panel(ctx, notices)
    now = ctx.now()
    since = queries.window_start(now, window)
    label = window_label(window)
    with ctx.database.read() as session:
        o = queries.overview(session, ctx.settings, now, since=since)
        views = connector_views(ctx, session)
        events = queries.recent_activity(session, 8)
        imports = queries.file_imports(session, 5)
    hexes = palette()
    st.caption(f"Reporting window: {label}, {fmt_time(since)} to {fmt_time(now)}. Alert time is the event timestamp, "
               f"or the ingest time when the source had none. Figures read from the database at {fmt_time(now)}.")

    st.caption(f"In the reporting window ({label})")
    st.html(kpi_html([
        ("Alerts in window", o.total_alerts, f"{o.stored_alerts} stored in total; newest {ago(o.newest_alert_at, now)}",
         "teal"),
        ("Assessed", o.assessed, f"{o.unassessed} of {o.total_alerts} not yet assessed", "info"),
        ("Out of distribution", o.out_of_distribution,
         f"{share(o.out_of_distribution, o.assessed)} of {o.assessed} assessed alerts (latest assessment)"
         if o.assessed else "no assessed alerts yet in this window", "ml"),
        ("Not scoreable", o.not_scoreable, f"models not run; of {o.assessed} assessed",
         "warn" if o.not_scoreable else "neutral"),
    ]))
    st.caption("Current state (not filtered by time)")
    st.html(kpi_html([
        ("Awaiting triage", o.awaiting_triage, "P1-P3 queues, not in a case, not duplicates; all stored alerts",
         "amber" if o.awaiting_triage else "ok"),
        ("Active cases", o.active_cases, ", ".join(f"{k} {v}" for k, v in sorted(o.cases_by_status.items())) or "none yet",
         "primary"),
        ("Pending approvals", o.pending_approvals, f"{o.open_manual_tasks} manual tasks open",
         "warn" if o.pending_approvals else "neutral"),
    ]))

    left, right = st.columns(2, gap="medium")
    with left:
        with st.container(border=True):
            st.subheader("Priority distribution")
            st.caption(f"Latest assessment per alert; alerts in the reporting window ({label}).")
            donut_chart([(p, o.priority.get(p, 0), hexes[p.lower()]) for p in ("P1", "P2", "P3", "P4")],
                        center=str(sum(o.priority.values())))
            st.html(priority_bar_html(o.priority))
            st.html(note_html(ML_NOTICE, "ml", "Model outputs"))
    with right:
        with st.container(border=True):
            st.subheader("Model coverage")
            st.caption(f"Latest assessment per alert in the reporting window ({label}); shares use the assessed "
                       "alerts of the same window. The centre is the number of alerts in the window.")
            donut_chart([("In distribution", o.in_distribution, hexes["teal"]),
                         ("Out of distribution", o.out_of_distribution, hexes["ml"]),
                         ("Not scoreable", o.not_scoreable, hexes["p2"]),
                         ("Not yet assessed", o.unassessed, hexes["none"])], center=str(o.total_alerts))
            st.html(note_html(OOD_NOTICE, "ml", "OOD"))

    with st.container(border=True):
        st.subheader("Processing path")
        st.caption("Correlation → Assessment → Case → Decision, in the order the worker runs them. "
                   f"Correlation and Assessment: alerts in the reporting window ({label}); groups with an alert in "
                   "the window. Case and Decision: all cases now (current state).")
        decided = sum(v for k, v in o.cases_by_status.items() if k in ("resolved", "closed"))
        all_cases = sum(o.cases_by_status.values())
        st.html(steps_html([
            ("Correlation", o.correlated, o.correlated / o.total_alerts if o.total_alerts else None,
             f"of {o.total_alerts} alerts · {o.duplicates} duplicates linked · {o.multi_alert_groups} multi-alert groups "
             f"of {o.groups}", "teal"),
            ("Assessment", o.assessed, o.assessed / o.total_alerts if o.total_alerts else None,
             f"of {o.total_alerts} alerts · in distribution {o.in_distribution} ({share(o.in_distribution, o.assessed)}) "
             f"· out of distribution {o.out_of_distribution} ({share(o.out_of_distribution, o.assessed)}) · not scoreable "
             f"{o.not_scoreable} ({share(o.not_scoreable, o.assessed)})", "info"),
            ("Case", o.active_cases, o.active_cases / all_cases if all_cases else None, "active cases", "amber"),
            ("Decision", decided, decided / all_cases if all_cases else None, "cases resolved or closed", "ok"),
        ]))
        st.caption(f"Workflow events waiting: {o.workflow_backlog}")

    left, right = st.columns([3, 2], gap="medium")
    with left:
        with st.container(border=True):
            st.subheader("Recent activity")
            st.caption("Latest 8 events from the hash-chained audit trail (not filtered by the reporting window).")
            st.html(timeline_html(activity_items(events, now)))
    with right:
        with st.container(border=True):
            st.subheader("Telemetry sources")
            st.caption("Current state (not filtered by time).")
            if not views:
                st.info("No connector profile is configured. Only historical imports can provide data.")
            for view in views:
                status_label, tone, meaning = provenance(view.status)
                st.html(f"<div class='socm-src'>{esc(view.name)} {pill(status_label, tone)}</div>"
                        f"<div class='socm-legend'>{esc(view.detail or meaning)}</div>"
                        f"<div class='socm-legend'>newest alert {esc(fmt_time(view.newest_alert_at))} &middot; "
                        f"last success {esc(ago(view.last_success_at, now))}</div>")
            if imports:
                st.html(f"<div style='margin-top:8px'>{pill('Historical import', 'neutral')} "
                        f"<span class='socm-legend'>{len(imports)} recent file runs; never live</span></div>")
            if st.button("Open Integrations & Health", key="cc_health", width="stretch"):
                go(ctx, "integrations")
