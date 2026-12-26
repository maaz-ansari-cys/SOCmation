"""E. Automation Center: M5 playbooks, action runs, approvals and manual tasks, with the M5 safety model."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from socmation.web import queries
from socmation.web.context import Context
from socmation.web.theme import DASH, ago, chip_column, esc, fmt_time, kpi_html, pill, status_color, text_or_dash
from socmation.web.views.common import can, go, header, pager, pager_controls, perform
from socmation.workflow.approvals import ApprovalService
from socmation.workflow.catalog import ACTION_RISK_CLASSES, RESTRICTED_ACTIONS

RISK = {"A": "A · internal record", "B": "B · notification", "C": "C · unused", "D": "D · restricted (approval only)"}
ACTION_STATUS = {
    "executed": "Executed (internal record or in-app notification)", "approval_requested": "Approval requested - not executed",
    "skipped_kill_switch": "Skipped (kill switch)", "failed": "Failed", "not_run": "Not run (earlier action failed)",
}
RUN_STATUS = {"completed": ("Completed", "ok"), "failed": ("Failed", "bad"), "halted": ("Halted by kill switch", "warn")}


def risk_color(label: str) -> str:
    return {"A": "green", "B": "blue", "C": "gray", "D": "red"}.get(label[:1], "gray")


def outcome_color(label: str) -> str:
    text = label.lower()
    if text.startswith("executed"):
        return "green"
    if text.startswith("approval"):
        return "orange"
    if text.startswith("failed"):
        return "red"
    return "gray"


def render(ctx: Context) -> None:
    header("Automation Center",
           "SOAR-inspired automation. Playbooks only write SOCmation records and notifications; restricted actions "
           "(host isolation, account disabling, firewall changes, IP blocking, commands) are never executed by SOCmation.")
    workflow = ctx.settings.workflow
    now = ctx.now()
    kill_switch_banner(workflow.kill_switch)
    with ctx.database.read() as session:
        pending = queries.approvals(session, now, status="pending")
        decided = queries.approvals(session, now, status="all", limit=50)
        tasks = queries.manual_tasks(session, open_only=False, limit=50)
        backlog, oldest = queries.workflow_backlog(session)
        outcomes = queries.action_outcomes(session)
    failed = sum(v for (r, s), v in outcomes.items() if s == "failed")
    open_tasks = sum(1 for t in tasks if t.status in ("open", "in_progress"))
    st.html(kpi_html([
        ("Pending approvals", len(pending), "a Lead decides; nothing executes", "warn" if pending else "neutral"),
        ("Manual tasks open", open_tasks, "in the latest 50 manual tasks" if len(tasks) >= 50 else
         "approved actions a person performs", "amber" if open_tasks else "neutral"),
        ("Workflow events waiting", backlog, f"oldest {ago(oldest, now)}" if oldest else "for the worker",
         "info" if backlog else "ok"),
        ("Failed actions recorded", failed, "playbook action runs", "bad" if failed else "ok"),
    ]))

    tab_approvals, tab_tasks, tab_runs, tab_playbooks = st.tabs(
        [f"Pending approvals ({len(pending)})", "Manual execution tasks", "Execution history", "Playbooks"])
    with tab_approvals:
        approvals_section(ctx, pending, decided, now)
    with tab_tasks:
        tasks_section(ctx, tasks)
    with tab_runs:
        runs_section(ctx)
    with tab_playbooks:
        playbooks_section(ctx)


def kill_switch_banner(engaged: bool) -> None:
    """Display only; the kill switch itself is the configuration value read by the workflow engine."""
    if engaged:
        st.error("Kill switch is ON (engaged): automation is stopped. Every playbook action is recorded as "
                 "skipped_kill_switch and nothing executes. Change workflow.kill_switch in the configuration to release it.",
                 icon=":material/block:")
    else:
        st.html(f"<div>{pill('Kill switch: not engaged', 'amber')} <span class='socm-legend'>Eligible automated actions "
                "may run: class A (internal records) and class B (in-app notifications). Restricted class D actions never "
                "run; they only create approval requests. Set workflow.kill_switch: true in the configuration to stop all "
                "automated actions.</span></div>")


def approvals_section(ctx: Context, pending, decided, now) -> None:
    principal = ctx.principal
    service = ApprovalService(ctx.database, expiry_hours=ctx.settings.workflow.approval_expiry_hours)
    if not can(ctx, "approval.decide"):
        st.info("Only the L2/Lead role decides approval requests (Admin does not). You can view them here.")
    if not pending:
        st.caption("No pending approval requests.")
    for row in pending:
        r = row.request
        with st.container(border=True):
            state = ("Pending - expired, awaiting the expiry job", "neutral") if row.expired_pending else ("Pending approval - not executed", "warn")
            st.html(f"<div><strong>AR-{r.id} {esc(r.action_name.replace('_', ' '))}</strong> {pill(*state)} "
                    f"<span class='socm-legend'>case C-{r.case_id} &middot; requested by {esc(row.requester)} "
                    f"{esc(ago(r.created_at, now))} &middot; expires {esc(fmt_time(r.expires_at))}</span></div>"
                    f"<div class='socm-legend'>Justification: {esc(r.justification)}</div>"
                    f"<div class='socm-mono'>{esc(r.params_json)}</div>")
            own = r.requester_user_id is not None and r.requester_user_id == principal.user_id
            if can(ctx, "approval.decide") and not row.expired_pending:
                if own:
                    st.caption("You requested this; another Lead must decide (separation of duties).")
                else:
                    decide_form(ctx, service, r)
            if st.button("Open case", key=f"ap_case_{r.id}"):
                go(ctx, "cases", selected_case=r.case_id)
    with st.expander("Decision history"):
        rows = [row for row in decided if row.request.status != "pending"]
        if not rows:
            st.caption("No decided or expired requests.")
        else:
            frame = pd.DataFrame([{
                "Request": f"AR-{x.request.id}", "Action": x.request.action_name, "Case": f"C-{x.request.case_id}",
                "Status": x.request.status, "Requested by": x.requester, "Decided by": text_or_dash(x.decider),
                "Decided": fmt_time(x.request.decided_at), "Comment": text_or_dash(x.request.decision_comment),
                "Manual task": (f"#{x.task.id} {x.task.status}" if x.task else DASH),
                "Executed by SOCmation": "never",
            } for x in rows])
            st.dataframe(frame, hide_index=True, width="stretch", column_config={
                "Status": chip_column(frame, "Status", status_color, width="small"),
                "Executed by SOCmation": chip_column(frame, "Executed by SOCmation", lambda v: "green", width="small")})


def decide_form(ctx: Context, service: ApprovalService, r) -> None:
    with st.form(f"decide_{r.id}"):
        comment = st.text_input("Decision comment (required)", key=f"decide_comment_{r.id}")
        confirm = st.checkbox("I understand that approval only creates a manual task; I or a colleague must perform "
                              "the action in the authorised tool", key=f"decide_confirm_{r.id}")
        approve_col, reject_col = st.columns(2)
        approve = approve_col.form_submit_button("Approve (create manual task)", type="primary")
        reject = reject_col.form_submit_button("Reject")
        if approve or reject:
            if approve and not confirm:
                st.error("Tick the confirmation box to approve.")
                return
            perform(lambda: service.decide(ctx.principal, r.id, approve=approve, comment=comment),
                    f"AR-{r.id} {'approved: a required manual task was added to the case' if approve else 'rejected'}. "
                    "Nothing was executed.")


def tasks_section(ctx: Context, tasks) -> None:
    if not tasks:
        st.caption("No manual execution tasks. They are created only when a Lead approves a restricted action.")
        return
    frame = pd.DataFrame([{
        "Task": f"#{t.id}", "Case": f"C-{t.case_id}", "Title": t.title, "Status": t.status,
        "Approval": f"AR-{t.approval_request_id}" if t.approval_request_id else "", "Completed by": t.completed_by or "",
        "Completed": fmt_time(t.completed_at) if t.completed_at else "",
    } for t in tasks])
    st.dataframe(frame, hide_index=True, width="stretch",
                 column_config={"Status": chip_column(frame, "Status", status_color, width="small")})
    st.caption("Complete these tasks on the case after performing the action outside SOCmation.")


def runs_section(ctx: Context) -> None:
    status = st.selectbox("Run status", ["any", "completed", "failed", "halted"], key="runs_status")
    if st.session_state.get("_runs_status") != status:
        st.session_state["_runs_status"] = status
        st.session_state["runs_page"] = 1
    page, size = pager("runs", 10**9, default_size=25)
    with ctx.database.read() as session:
        result = queries.playbook_runs(session, page=page, size=st.session_state.get("runs_size", 25), status=status)
    st.session_state["runs_page"] = result.page
    if not result.total:
        st.caption("No playbook runs recorded.")
        return
    for run, actions in result.rows:
        label, tone = RUN_STATUS.get(run.status, (run.status, "neutral"))
        with st.container(border=True):
            st.html(f"<div><strong>{esc(run.playbook_id)}</strong> {pill(label, tone)} <span class='socm-legend'>run "
                    f"{run.id} &middot; event {run.domain_event_id} &middot; case C-{run.case_id} &middot; "
                    f"{esc(fmt_time(run.started_at))}</span></div>")
            frame = pd.DataFrame([{
                "#": a.position, "Action": a.action_name, "Risk class": RISK.get(a.risk_class, a.risk_class),
                "Outcome": ACTION_STATUS.get(a.status, a.status), "Actor": a.actor, "Error": a.error or "",
            } for a in actions])
            st.dataframe(frame, hide_index=True, width="stretch", column_config={
                "Risk class": chip_column(frame, "Risk class", risk_color),
                "Outcome": chip_column(frame, "Outcome", outcome_color)})
    pager_controls("runs", result.page, result.pages, result.total, size_options=(10, 25, 50))


def playbooks_section(ctx: Context) -> None:
    playbooks = ctx.settings.workflow.playbooks
    st.caption(f"From the configuration file. Approval requests expire after {ctx.settings.workflow.approval_expiry_hours} h.")
    if not playbooks:
        st.caption("No playbooks configured.")
    for p in playbooks:
        with st.container(border=True):
            st.html(f"<div><strong>{esc(p.id)}</strong> {pill('enabled', 'ok') if p.enabled else pill('disabled', 'neutral')}"
                    f" <span class='socm-legend'>trigger {esc(p.trigger)}"
                    + (f" &middot; priority {esc(p.min_priority)} or higher" if p.min_priority else "")
                    + (f" &middot; rule groups {esc(', '.join(p.rule_groups_any))}" if p.rule_groups_any else "") + "</span></div>")
            frame = pd.DataFrame([{
                "#": i, "Action": step.action, "Risk class": RISK.get(ACTION_RISK_CLASSES[step.action], "?"),
                "What happens": "creates an approval request only" if step.action in RESTRICTED_ACTIONS else "runs automatically",
            } for i, step in enumerate(p.actions)])
            st.dataframe(frame, hide_index=True, width="stretch", column_config={
                "Risk class": chip_column(frame, "Risk class", risk_color),
                "What happens": chip_column(frame, "What happens",
                                            lambda v: "orange" if v.startswith("creates") else "green")})
