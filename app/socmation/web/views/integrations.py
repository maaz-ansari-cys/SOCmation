"""F. Integrations & System Health: M6 connector state, configuration health, worker, database, imports."""

from __future__ import annotations

import pandas as pd
import streamlit as st
from sqlalchemy import text

from socmation.audit.writer import verify_chain
from socmation.connectors.state import get_state, status_view
from socmation.persistence.migrate import current_revision, head_revision
from socmation.web import queries
from socmation.web.context import Context
from socmation.web.operations import UploadError, import_upload, run_health_check, secret_configured
from socmation.web.theme import DASH, HISTORICAL, ago, chip_column, esc, fmt_time, pill, provenance, status_color, text_or_dash
from socmation.web.views.common import SERVICE_ERRORS, can, flash, header

STEP_TONE = {"ok": "ok", "warn": "warn", "fail": "bad", "skip": "neutral"}


def check_color(result: str) -> str:
    """Chip colour for a configuration-health result. Display only."""
    text = result.lower()
    if any(bad in result for bad in ("OFF", "MISSING", "NOT set")) or text.startswith("no ("):
        return "red"
    if text in ("not configured", "none"):
        return "gray"
    if text in ("yes", "on", "present", "configured") or text.endswith(" is set"):
        return "green"
    return "blue"


def error_display(last_error, last_error_at, consecutive_failures, last_success_at) -> tuple[str, str]:
    """(label, text) for the connector's recorded error. Display only; the stored error history is never cleared.

    * failures > 0: the error is the current failure.
    * a successful synchronization after the error: the error is resolved history.
    * otherwise the most recent recorded error, with its time.
    """
    if not last_error:
        return "Last error", DASH
    when = fmt_time(last_error_at)
    if consecutive_failures > 0:
        return "Current failure", f"{last_error} (at {when}; {consecutive_failures} consecutive failure(s))"
    if last_success_at is not None and (last_error_at is None or last_success_at > last_error_at):
        return "Most recent error (resolved)", f"{last_error} (at {when}; successful sync since, last at {fmt_time(last_success_at)})"
    return "Most recent error", f"{last_error} (at {when})"


def render(ctx: Context) -> None:
    header("Integrations & System Health",
           "Connection health and configuration health are shown separately. No credential or secret value is displayed.")
    now = ctx.now()
    with ctx.database.read() as session:
        states = {p.id: get_state(session, p.id) for p in ctx.settings.connectors}
        views = [(p, status_view(states[p.id], p, now)) for p in ctx.settings.connectors]
        error_times = {pid: (state.last_error_at if state else None) for pid, state in states.items()}
        activity = queries.worker_activity(session)
        imports = queries.file_imports(session)
        runs = queries.indexer_runs(session, 10)
        rejected = queries.rejections(session)
        agents = queries.agents(session)
        journal = session.execute(text("PRAGMA journal_mode")).scalar()
    tabs = st.tabs(["Wazuh connectors", "Worker & database", "Historical imports", "Agent inventory"])
    with tabs[0]:
        connectors(ctx, views, runs, rejected, now, error_times)
    with tabs[1]:
        worker_and_database(ctx, views, activity, journal, now)
    with tabs[2]:
        historical(ctx, imports, rejected)
    with tabs[3]:
        inventory(agents)


def connectors(ctx: Context, views, runs, rejected, now, error_times=None) -> None:
    if not views:
        st.info("No connector profile is configured (connectors: [] in the configuration). "
                f"The configuration was read from {ctx.config_path} at {fmt_time(ctx.loaded_at)}.")
        return
    for profile, view in views:
        label, tone, meaning = provenance(view.status)
        with st.container(border=True):
            st.html(f"<div><strong>{esc(profile.name)}</strong> <span class='socm-mono'>{esc(profile.id)}</span> "
                    f"{pill(label, tone)}</div><div class='socm-legend'>{esc(view.detail or meaning)}</div>")
            if view.tls_insecure:
                st.warning("TLS certificate verification is disabled for this profile (tls.verify: false).")
            conn, conf = st.columns(2, gap="medium")
            error_label, error_text = error_display(view.last_error, (error_times or {}).get(profile.id),
                                                    view.consecutive_failures, view.last_success_at)
            with conn:
                st.markdown("**Connection health**")
                st.dataframe(pd.DataFrame([{"Item": k, "Value": v} for k, v in (
                    ("Endpoint", text_or_dash(view.endpoint)), ("Newest alert", fmt_time(view.newest_alert_at)),
                    ("Last success", f"{fmt_time(view.last_success_at)} ({ago(view.last_success_at, now)})"),
                    ("Last attempt", fmt_time(view.last_attempt_at)), ("Consecutive failures", str(view.consecutive_failures)),
                    ("Next attempt", fmt_time(view.next_attempt_at)), (error_label, error_text),
                    ("Alerts stored", str(view.alerts_ingested)), ("Cursor", text_or_dash(view.cursor)),
                    ("Server API", f"{view.manager_status or 'not checked'}: {text_or_dash(view.manager_detail)}"),
                )]), hide_index=True, width="stretch",
                    column_config={"Item": st.column_config.TextColumn(pinned=True, width="medium"),
                                   "Value": st.column_config.TextColumn(width="large")})
                if error_label == "Current failure":
                    st.error(f"Current failure: {view.last_error}")
            with conf:
                st.markdown("**Configuration health**")
                frame = pd.DataFrame(config_health(profile))
                st.dataframe(frame, hide_index=True, width="stretch",
                             column_config={"Result": chip_column(frame, "Result", check_color, width="large")})
            if can(ctx, "audit.verify"):  # lead and admin
                if st.button("Run read-only connection test", key=f"health_{profile.id}"):
                    health_check(ctx, profile)
            else:
                st.caption("The connection test is available to the Lead and Admin roles.")
    if runs:
        with st.expander("Recent connector synchronization runs"):
            frame = pd.DataFrame([{"Run": r.id, "Profile": r.source_name, "Status": r.status, "Read": r.rows_read,
                                   "New": r.rows_accepted, "Replayed": r.rows_replayed, "Rejected": r.rows_rejected,
                                   "Started": fmt_time(r.started_at), "Error": r.error or ""} for r in runs])
            st.dataframe(frame, hide_index=True, width="stretch",
                         column_config={"Status": chip_column(frame, "Status", status_color, width="small")})
    if rejected[1]:
        st.caption(f"{rejected[1]} Indexer document(s) without a usable _source were recorded as connector rejections.")


def config_health(profile) -> list[dict]:
    rows = [{"Check": "Profile enabled", "Result": "yes" if profile.enabled else "no (disabled)"}]
    indexer = profile.indexer
    if indexer is None:
        return rows + [{"Check": "Indexer endpoint", "Result": "not configured"}]
    secret = secret_configured(indexer.password_secret)
    rows += [
        {"Check": "Index pattern", "Result": indexer.index_pattern},
        {"Check": "TLS verification", "Result": "on" if indexer.tls.verify else "OFF (insecure)"},
        {"Check": "Trusted CA file", "Result": ("present" if indexer.tls.ca_file.is_file() else "MISSING")
         if indexer.tls.ca_file else "public CAs only"},
        {"Check": "Certificate name (server_name)", "Result": indexer.tls.server_name or "URL host"},
        {"Check": "Username", "Result": indexer.username or "none"},
        {"Check": "Password secret", "Result": "none" if secret is None else
         (f"SOCMATION_{indexer.password_secret.upper()} is set" if secret else f"SOCMATION_{indexer.password_secret.upper()} NOT set")},
        {"Check": "Poll interval / freshness", "Result": f"{profile.poll_interval_seconds}s / {indexer.freshness_seconds}s"},
        {"Check": "Overlap (late-arrival window)", "Result": f"{indexer.overlap_seconds}s; later arrivals are not retrieved"},
        {"Check": "Server API", "Result": "configured" if profile.manager_api and profile.manager_api.enabled else "not configured"},
    ]
    return rows


def health_check(ctx: Context, profile) -> None:
    try:
        with st.spinner("Testing the connection (read-only)..."):
            report, _ = run_health_check(ctx.principal, profile)
    except (UploadError, *SERVICE_ERRORS) as error:
        st.error(f"Not run: {error}")
        return
    st.markdown(f"**Verdict: {report.verdict}**")
    for step in report.steps:
        st.html(f"<div>{pill(step.result, STEP_TONE.get(step.result, 'neutral'))} <strong>{esc(step.name)}</strong> "
                f"<span class='socm-legend'>{esc(step.message)}</span></div>")
    if report.field_types:
        with st.expander("Field mappings seen in the alert indices"):
            st.json(report.field_types)
    st.caption("This test wrote nothing and did not change connector or worker state.")


def worker_and_database(ctx: Context, views, activity, journal, now) -> None:
    st.markdown("**Worker** (inferred from recorded activity; the worker has no heartbeat of its own)")
    latest = activity.latest
    expected = min((p.poll_interval_seconds for p, _ in views if p.enabled), default=None)
    if latest is None:
        st.html(pill("No worker activity recorded", "neutral"))
    elif expected is not None and activity.last_connector_attempt and \
            (now - activity.last_connector_attempt).total_seconds() <= 3 * expected + 120:
        st.html(pill("Active", "ok") + f" <span class='socm-legend'>last connector attempt "
                f"{esc(ago(activity.last_connector_attempt, now))}</span>")
    else:
        st.html(pill("No recent connector activity", "warn") + f" <span class='socm-legend'>last activity "
                f"{esc(ago(latest, now))}</span>")
    st.caption("Worker order: connector synchronization, then Correlation → Assessment → Case, then workflow events.")
    st.dataframe(pd.DataFrame([{"Step": k, "Last activity": fmt_time(v), "Age": ago(v, now)} for k, v in (
        ("Connector attempt", activity.last_connector_attempt), ("Connector success", activity.last_connector_success),
        ("Correlation", activity.last_correlation), ("Assessment", activity.last_assessment),
        ("Case (case engine)", activity.last_case_evaluation), ("Workflow event processed", activity.last_event_processed),
    )]), hide_index=True, width="stretch", column_config={"Step": st.column_config.TextColumn(pinned=True)})
    st.markdown("**Database**")
    path = ctx.settings.database.path
    current, head = current_revision(ctx.database.engine), head_revision()
    size = path.stat().st_size if path.exists() else 0
    st.dataframe(pd.DataFrame([{"Item": k, "Value": v} for k, v in (
        ("Engine", "SQLite"), ("Journal mode", str(journal)), ("File size", f"{size / 1_048_576:.1f} MiB"),
        ("Schema revision", f"{current} ({'current' if current == head else 'NOT current; head is ' + head})"),
        ("Configuration file", f"{ctx.config_path} (read {fmt_time(ctx.loaded_at)})"),
    )]), hide_index=True, width="stretch")
    if can(ctx, "audit.verify"):
        if st.button("Verify the audit hash chain", key="verify_chain"):
            with ctx.database.read() as session:
                result = verify_chain(session)
            if result.valid:
                st.success(f"Audit chain valid: {result.checked} events checked.")
            else:
                st.error(f"Audit chain BROKEN at event {result.first_invalid_id}: {result.problem}")


def historical(ctx: Context, imports, rejected) -> None:
    label, tone, meaning = HISTORICAL
    st.html(f"{pill(label, tone)} <span class='socm-legend'>{esc(meaning)}</span>")
    if imports:
        frame = pd.DataFrame([{
            "Run": r.id, "Kind": "CSV" if r.source_system == "csv" else "Wazuh JSON/JSONL", "File": r.source_name,
            "Format": r.source_format or "", "Status": r.status, "Read": r.rows_read, "New": r.rows_accepted,
            "Replayed": r.rows_replayed, "Rejected": r.rows_rejected, "Started": fmt_time(r.started_at),
            "Content SHA-256": (r.source_sha256 or "")[:16], "Error": r.error or "",
        } for r in imports])
        st.dataframe(frame, hide_index=True, width="stretch",
                     column_config={"Status": chip_column(frame, "Status", status_color, width="small")})
    else:
        st.caption("No historical imports.")
    if rejected[0]:
        st.caption(f"{rejected[0]} rejected file row(s) are kept with their exact text and reason.")
    if ctx.principal.role != "admin":
        st.caption("Uploading historical files is limited to the Admin role.")
        return
    with st.form("upload", clear_on_submit=True):
        st.markdown("**Import a historical file** (Admin)")
        st.caption("CSV with the six model feature columns, or a Wazuh JSON/JSONL export (gzip allowed). The file is kept "
                   "in the data volume; replays of already imported records are skipped. Imported alerts are never shown as live.")
        file = st.file_uploader("File", type=["csv", "gz", "json", "jsonl", "ndjson", "log"])
        fmt = st.selectbox("JSON format", ["detect from the file name", "json", "jsonl"])
        if st.form_submit_button("Import"):
            if file is None:
                st.error("Choose a file first.")
                return
            try:
                with st.spinner("Importing..."):
                    summary = import_upload(ctx.database, ctx.settings, ctx.principal, file.name, file.getvalue(), now=ctx.now(),
                                            json_format=None if fmt.startswith("detect") else fmt)
            except (UploadError, OSError, *SERVICE_ERRORS) as error:
                st.error(f"Not imported: {error}")
                return
            message = (f"Run {summary.run_id} {summary.status}: {summary.rows_read} read, {summary.rows_accepted} new, "
                       f"{summary.rows_replayed} replayed, {summary.rows_rejected} rejected.")
            if summary.status == "completed":
                flash(message + " The worker will correlate and assess the new alerts.")
                st.rerun()
            st.error(message + (f" {summary.error}" if summary.error else ""))


def inventory(agents) -> None:
    if not agents:
        st.caption("No agent inventory. It is read from the optional Wazuh Server API when a profile configures it.")
        return
    frame = pd.DataFrame([{
        "Profile": a.profile_id, "Agent": a.agent_id, "Name": a.name, "IP": a.ip, "Status": a.status, "OS": a.os_name,
        "Version": a.agent_version, "Last keep-alive": a.last_keep_alive, "In inventory": a.in_inventory,
        "Fetched": fmt_time(a.fetched_at),
    } for a in agents])
    st.dataframe(frame, hide_index=True, width="stretch",
                 column_config={"Status": chip_column(frame, "Status", status_color, width="small")})
