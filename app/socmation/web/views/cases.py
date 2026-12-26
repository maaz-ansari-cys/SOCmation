"""D. Case Management Workspace: the M4/M5 case services, with their permissions and lifecycle guards."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from socmation.cases.lifecycle import ACTIVE, DISPOSITIONS, priority_rank
from socmation.cases.service import CaseService
from socmation.web import queries
from socmation.web.context import Context
from socmation.web.export import export_case
from socmation.web.theme import (
    DASH,
    STATUS_COLOR,
    chip_column,
    correlation_key_label,
    esc,
    fmt_time,
    model_color,
    pill,
    priority_badge,
    priority_color,
    status_color,
    text_or_dash,
)
from socmation.web.views.common import SERVICE_ERRORS, can, go, header, pager, pager_controls, perform
from socmation.workflow.approvals import ApprovalService
from socmation.workflow.catalog import RESTRICTED_ACTIONS

STATUS_FILTER = {"Active": "active", "All": "all", "New": "new", "Open": "open", "Investigating": "investigating",
                 "Escalated": "escalated", "Resolved": "resolved", "Closed": "closed"}
ASSIGNEE_FILTER = {"Anyone": "any", "Assigned to me": "me", "Unassigned": "unassigned"}
TRANSITION_LABEL = {"open": "Acknowledge (open)", "investigating": "Start or resume investigation", "escalated": "Escalate",
                    "resolved": "Resolve", "closed": "Close (lead review)"}
KIND_COLOR = {"transition": "violet", "event": "blue", "evidence": "green"}
TASK_STATE = {"open": ("Open", "neutral"), "in_progress": ("In progress", "info"), "done": ("Done", "ok"),
              "cancelled": ("Cancelled", "neutral")}


def services(ctx: Context) -> tuple[CaseService, ApprovalService]:
    return (CaseService(ctx.database, checklists=ctx.settings.checklists),
            ApprovalService(ctx.database, expiry_hours=ctx.settings.workflow.approval_expiry_hours))


def render(ctx: Context) -> None:
    header("Case Management", "Cases, evidence, tasks and decisions. Every change goes through the case Service Layer and is audited.")
    if can(ctx, "case.create"):
        with st.expander("New case"):
            with st.form("new_case"):
                title = st.text_input("Title")
                prio = st.selectbox("Priority", ["P1", "P2", "P3", "P4"], index=2)
                reason = st.text_input("Reason", placeholder="why a case is needed")
                if st.form_submit_button("Create case"):
                    case_service, _ = services(ctx)
                    perform(lambda: case_service.create_case(ctx.principal, title=title, priority=prio,
                                                             reason=reason.strip() or "opened manually"), "Case created.")
    c1, c2, c3, c4 = st.columns([1, 1.3, 1, 2])
    status = c1.selectbox("Status", list(STATUS_FILTER), key="cf_status")
    prios = c2.pills("Priority", ["P1", "P2", "P3", "P4"], selection_mode="multi", key="cf_prio")
    assignee = c3.selectbox("Assignee", list(ASSIGNEE_FILTER), key="cf_assignee")
    text = c4.text_input("Search", key="cf_case_text", placeholder="title or case number")
    filters = queries.CaseFilters(STATUS_FILTER[status], tuple(prios or ()), ASSIGNEE_FILTER[assignee], text or "")
    if st.session_state.get("_case_filters") != filters:
        st.session_state["_case_filters"] = filters
        st.session_state["cases_page"] = 1
    page, size = pager("cases", 10**9, default_size=25)
    with ctx.database.read() as session:
        result = queries.case_page(session, filters, me=ctx.principal.user_id, page=page, size=st.session_state.get("cases_size", 25))
    st.session_state["cases_page"] = result.page
    if result.total:
        frame = pd.DataFrame([{
            "Case": f"C-{c.id}", "Priority": c.priority, "Status": c.status, "Title": c.title,
            "Assignee": user or "unassigned", "Alerts": c.alert_count, "Required tasks open": open_required,
            "Disposition": c.disposition or DASH, "Updated": fmt_time(c.updated_at), "id": c.id,
        } for c, user, open_required in result.rows])
        event = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                             key="cases_table", column_order=[c for c in frame.columns if c != "id"],
                             column_config={"Case": st.column_config.TextColumn(pinned=True, width="small"),
                                            "Priority": chip_column(frame, "Priority", priority_color, solid=True, width="small"),
                                            "Status": chip_column(frame, "Status", status_color, width="small"),
                                            "Assignee": chip_column(frame, "Assignee",
                                                                    lambda v: "gray" if v == "unassigned" else "blue"),
                                            "Disposition": chip_column(frame, "Disposition", lambda v: "green"),
                                            "Title": st.column_config.TextColumn(width="large")})
        pager_controls("cases", result.page, result.pages, result.total, size_options=(10, 25, 50))
        if event and event.selection and event.selection.rows:
            st.session_state["selected_case"] = int(frame.iloc[event.selection.rows[0]]["id"])
    else:
        st.info("No cases match these filters." if filters != queries.CaseFilters() else
                "No active cases. The case engine opens cases for P1/P2 alerts; analysts can open one from an alert, "
                "a correlation group or the New case form.")
    case_id = st.session_state.get("selected_case")
    if case_id:
        workspace(ctx, int(case_id))


def workspace(ctx: Context, case_id: int) -> None:
    with ctx.database.read() as session:
        d = queries.case_detail(session, case_id)
        users = queries.active_users(session)
        others = queries.active_cases_brief(session, exclude=case_id)
    if d is None:
        st.warning(f"Case C-{case_id} does not exist.")
        st.session_state.pop("selected_case", None)
        return
    c = d.case
    with st.container(border=True):
        top = st.columns([5, 1])
        top[0].subheader(f"C-{c.id} · {c.title}")
        top[0].markdown(f"{priority_badge(c.priority)} :{STATUS_COLOR.get(c.status, 'blue')}-badge[{c.status}] "
                        + (f":green-badge[{c.disposition}]" if c.disposition else "")
                        + f" · assignee **{d.assignee.username if d.assignee else 'unassigned'}** · {c.alert_count} alert(s) · "
                        f"version {c.version}")
        if top[1].button("Close panel", key="case_close"):
            st.session_state.pop("selected_case", None)
            st.rerun()
        tabs = st.tabs(["Overview", "Alerts", "Tasks", "Evidence & notes", "Timeline", "Approvals", "Audit", "Export"])
        with tabs[0]:
            overview(ctx, d, users, others)
        with tabs[1]:
            alerts_tab(ctx, d)
        with tabs[2]:
            tasks_tab(ctx, d, users)
        with tabs[3]:
            evidence_tab(ctx, d)
        with tabs[4]:
            timeline_tab(d)
        with tabs[5]:
            approvals_tab(ctx, d)
        with tabs[6]:
            audit_tab(d)
        with tabs[7]:
            export_tab(ctx, d)


def overview(ctx: Context, d: queries.CaseDetail, users, others) -> None:
    c = d.case
    info, act = st.columns([1, 1], gap="medium")
    with info:
        st.markdown(f"- Origin: **{c.origin}** · created by `{c.created_by}` at {fmt_time(c.created_at)}\n"
                    f"- Correlation basis: {correlation_key_label(c.correlation_key) if c.correlation_key else DASH}\n"
                    + (f"- Previous case for this key: C-{c.previous_case_id}\n" if c.previous_case_id else "")
                    + (f"- Escalated to: **{c.escalation_target}**\n" if c.escalation_target else "")
                    + (f"- Merged into: C-{c.merged_into_case_id}\n" if c.merged_into_case_id else ""))
        if c.correlation_key:
            with st.expander("Stored correlation key"):
                st.code(c.correlation_key, language=None)
        if c.summary:
            st.markdown("**Summary**")
            st.text(c.summary)
        st.markdown("**Affected entities** (from attached alerts)")
        st.dataframe(pd.DataFrame([{"Kind": k.replace("_", " "), "Values": text_or_dash(", ".join(v))}
                                   for k, v in d.entities.items() if k != "alerts"]), hide_index=True, width="stretch")
        required_open = [t for t in d.tasks if t.required and t.status in ("open", "in_progress")]
        if required_open and c.status in ACTIVE:
            st.warning(f"{len(required_open)} required task(s) open: the case cannot be resolved until they are done or cancelled.")
    with act:
        if c.status not in ACTIVE:
            st.caption(f"The case is {c.status}." + (" A Lead may close it or an analyst may reopen it." if c.status == "resolved" else ""))
        lifecycle(ctx, d)
        if c.status in ACTIVE:
            assignment(ctx, d, users)
            priority_change(ctx, d)
            if c.status == "new" and can(ctx, "case.merge"):
                merge(ctx, d, others)


def lifecycle(ctx: Context, d: queries.CaseDetail) -> None:
    c = d.case
    targets = queries.allowed_transitions(c.status, ctx.principal.role)
    if not targets:
        return
    with st.form(f"transition_{c.id}"):
        st.markdown("**Change status**")
        to = st.selectbox("Action", targets, format_func=lambda t: TRANSITION_LABEL.get(t, t))
        reason = st.text_input("Reason (required)")
        disposition = st.selectbox("Disposition (for resolve)", ["-"] + list(DISPOSITIONS))
        summary = st.text_area("Summary (for resolve)", height=80)
        target = st.text_input("Escalation target (for escalate)", placeholder="e.g. L2 on-call")
        confirm = st.checkbox("I confirm this decision")
        if st.form_submit_button("Apply"):
            if to in ("resolved", "closed") and not confirm:
                st.error("Resolving or closing a case needs the confirmation box ticked.")
                return
            case_service, _ = services(ctx)
            perform(lambda: case_service.transition(
                ctx.principal, c.id, to, reason=reason, disposition=None if disposition == "-" else disposition,
                summary=summary or None, escalation_target=target or None, expected_version=c.version,
            ), f"Case C-{c.id} is now {to}.")


def assignment(ctx: Context, d: queries.CaseDetail, users) -> None:
    c = d.case
    case_service, _ = services(ctx)
    me = ctx.principal
    with st.form(f"assign_{c.id}"):
        st.markdown("**Assignment**")
        if can(ctx, "case.assign_other"):
            labels = {"unassigned": None, **{f"{u.username} ({u.role})": u.id for u in users}}
            current = next((k for k, v in labels.items() if v == c.assignee_id), "unassigned")
            choice = st.selectbox("Assignee", list(labels), index=list(labels).index(current))
            assignee = labels[choice]
        else:
            assignee = me.user_id
            st.caption("Your role can assign cases to yourself only.")
        reason = st.text_input("Reason", key=f"assign_reason_{c.id}")
        if st.form_submit_button("Assign to me" if not can(ctx, "case.assign_other") else "Save assignment"):
            perform(lambda: case_service.assign(me, c.id, assignee, reason=reason or "assignment", expected_version=c.version),
                    "Assignment saved." + (" The case moved to Open." if c.status == "new" and assignee else ""))


def priority_change(ctx: Context, d: queries.CaseDetail) -> None:
    c = d.case
    if not can(ctx, "case.set_priority"):
        return
    with st.form(f"priority_{c.id}"):
        st.markdown("**Priority**")
        prio = st.selectbox("New priority", ["P1", "P2", "P3", "P4"], index=priority_rank(c.priority) - 1)
        reason = st.text_input("Reason (required)", key=f"prio_reason_{c.id}")
        if not can(ctx, "case.lower_priority"):
            st.caption("Lowering priority needs the Lead or Admin role.")
        if st.form_submit_button("Change priority"):
            case_service, _ = services(ctx)
            perform(lambda: case_service.set_priority(ctx.principal, c.id, prio, reason=reason, expected_version=c.version),
                    f"Priority set to {prio}.")


def merge(ctx: Context, d: queries.CaseDetail, others) -> None:
    c = d.case
    if not others:
        return
    with st.form(f"merge_{c.id}"):
        st.markdown("**Merge into another active case** (this case closes as a duplicate)")
        labels = {f"C-{cid} [{prio}] {title}": cid for cid, prio, title in others}
        target = st.selectbox("Target case", list(labels))
        reason = st.text_input("Reason (required)", key=f"merge_reason_{c.id}")
        confirm = st.checkbox("I confirm the merge; it cannot be undone")
        if st.form_submit_button("Merge"):
            if not confirm:
                st.error("Tick the confirmation box to merge.")
                return
            case_service, _ = services(ctx)
            perform(lambda: case_service.merge(ctx.principal, c.id, labels[target], reason=reason),
                    f"Merged into C-{labels[target]}.")


def alerts_tab(ctx: Context, d: queries.CaseDetail) -> None:
    if not d.alerts:
        st.caption("No alerts attached.")
        return
    from socmation.web.views.alerts import ml_label

    frame = pd.DataFrame([{"Time": fmt_time(a.time), "Priority": a.priority or "-", "Rule": a.rule_id,
                           "Description": a.description or "", "Agent": a.agent, "Source IP": a.src_ip or "",
                           "Model": ml_label(a), "uid": a.alert_uid} for a in d.alerts])
    pick = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                        key=f"case_alerts_{d.case.id}", column_order=[c for c in frame.columns if c != "uid"],
                        column_config={"Priority": chip_column(frame, "Priority", priority_color, solid=True, width="small"),
                                       "Model": chip_column(frame, "Model", model_color)})
    if pick and pick.selection and pick.selection.rows:
        go(ctx, "alerts", selected_alert=frame.iloc[pick.selection.rows[0]]["uid"])
    st.caption("Select an alert to investigate it in the Alert Queue.")


def tasks_tab(ctx: Context, d: queries.CaseDetail, users) -> None:
    c = d.case
    case_service, _ = services(ctx)
    if not d.tasks:
        st.caption("No tasks on this case.")
    for t in d.tasks:
        label, tone = TASK_STATE.get(t.status, (t.status, "neutral"))
        origin = {"template": "checklist", "approval": "manual execution (approved action)", "analyst": "analyst",
                  "workflow": "workflow"}.get(t.origin, t.origin)
        with st.container(border=True):
            st.html(f"<div><strong>#{t.id} {esc(t.title)}</strong> {pill(label, tone)} "
                    f"{pill('required', 'warn') if t.required else ''} <span class='socm-legend'>{esc(origin)}"
                    f"{' &middot; assignee ' + esc(d.users.get(t.assignee_id)) if t.assignee_id else ''}</span></div>")
            if t.description:
                st.caption(t.description)
            if t.status == "done":
                st.caption(f"Completed by {t.completed_by} at {fmt_time(t.completed_at)}")
            if t.status == "cancelled":
                st.caption(f"Cancelled: {t.cancel_reason}")
            if t.status in ("open", "in_progress") and c.status in ACTIVE and can(ctx, "task.manage"):
                cols = st.columns([1, 1, 2, 1])
                if t.status == "open" and cols[0].button("Start", key=f"task_start_{t.id}"):
                    perform(lambda t=t: case_service.update_task(ctx.principal, t.id, status="in_progress", expected_version=t.version),
                            f"Task #{t.id} started.")
                if cols[1].button("Mark done", key=f"task_done_{t.id}"):
                    perform(lambda t=t: case_service.update_task(ctx.principal, t.id, status="done", reason="completed",
                                                                 expected_version=t.version), f"Task #{t.id} done.")
                reason = cols[2].text_input("Cancel reason", key=f"task_reason_{t.id}", label_visibility="collapsed",
                                            placeholder="reason to cancel")
                if cols[3].button("Cancel task", key=f"task_cancel_{t.id}"):
                    perform(lambda t=t: case_service.update_task(ctx.principal, t.id, status="cancelled", reason=reason,
                                                                 expected_version=t.version), f"Task #{t.id} cancelled.")
                if (t.required or t.origin == "approval") and not can(ctx, "task.cancel_required"):
                    st.caption("Cancelling a required or approval task needs the Lead or Admin role.")
    if c.status in ACTIVE and can(ctx, "task.manage"):
        with st.form(f"new_task_{c.id}"):
            st.markdown("**Add a task**")
            title = st.text_input("Title")
            description = st.text_input("Description (optional)")
            required = st.checkbox("Required before resolution")
            if st.form_submit_button("Add task"):
                perform(lambda: case_service.create_task(ctx.principal, c.id, title, required=required,
                                                         description=description or None), "Task added.")


def evidence_tab(ctx: Context, d: queries.CaseDetail) -> None:
    c = d.case
    if not d.evidence:
        st.caption("No evidence yet.")
    for e in d.evidence:
        valid, problem = d.evidence_checks.get(e.id, (None, None))
        badge = pill("integrity verified", "ok") if valid else pill(f"integrity FAILED: {problem}", "bad")
        with st.container(border=True):
            st.html(f"<div><strong>#{e.id} {esc(e.evidence_type.replace('_', ' '))}</strong> {badge} "
                    f"<span class='socm-legend'>{esc(e.source)} &middot; {esc(e.created_by)} &middot; "
                    f"{esc(fmt_time(e.created_at))}</span></div><div class='socm-mono'>{esc(e.content_ref)}</div>")
            content = queries.json.loads(e.content_json)
            if e.evidence_type == "note" and isinstance(content, dict) and "text" in content:
                st.text(content["text"])
            else:
                with st.expander("Content"):
                    st.json(content)
            st.caption(f"sha256 {e.content_sha256}")
    if c.status in ACTIVE and can(ctx, "evidence.add"):
        with st.form(f"evidence_{c.id}", clear_on_submit=True):
            st.markdown("**Add a note or reference** (append-only; SOCmation never fetches referenced files or URLs)")
            kind = st.selectbox("Type", ["note", "file_reference", "external_reference"],
                                format_func=lambda k: {"note": "Analyst note", "file_reference": "File reference",
                                                       "external_reference": "External reference"}[k])
            reference = st.text_input("Reference", placeholder="note title, file path, ticket id or URL")
            text = st.text_area("Text", height=100)
            digest = st.text_input("SHA-256 you computed (optional, for file references)")
            if st.form_submit_button("Save"):
                content = {"text": text}
                if digest.strip():
                    content["analyst_sha256"] = digest.strip()
                case_service, _ = services(ctx)
                perform(lambda: case_service.add_evidence(ctx.principal, c.id, kind, reference or f"{kind} by {ctx.principal.name}",
                                                          content, reason="added in the analyst workbench"), "Saved to the case.")
    st.caption("Classification overrides are not supported by the backend; record findings as analyst notes.")


def timeline_tab(d: queries.CaseDetail) -> None:
    if not d.timeline:
        st.caption("No history.")
        return
    frame = pd.DataFrame([{"Time": fmt_time(i["at"]), "Kind": i["kind"], "Actor": i["actor"], "What": i["summary"],
                           "Detail": queries.json.dumps(i["detail"], default=str)[:300]} for i in d.timeline])
    st.dataframe(frame, hide_index=True, width="stretch",
                 column_config={"Kind": chip_column(frame, "Kind", lambda v: KIND_COLOR.get(v, "gray"), width="small")})


def approvals_tab(ctx: Context, d: queries.CaseDetail) -> None:
    c = d.case
    st.caption("Restricted actions are never performed by SOCmation. A Lead's approval creates a required manual-execution "
               "task; a person carries out the action in the authorised tool and records the result.")
    for r in d.approvals:
        status = {"pending": ("Pending approval - not executed", "warn"), "approved": ("Approved - manual task created", "info"),
                  "rejected": ("Rejected", "neutral"), "expired": ("Expired", "neutral")}.get(r.status, (r.status, "neutral"))
        st.html(f"<div><strong>AR-{r.id} {esc(r.action_name)}</strong> {pill(*status)} <span class='socm-legend'>"
                f"requested by {esc(r.requested_by)} &middot; expires {esc(fmt_time(r.expires_at))}</span></div>"
                f"<div class='socm-legend'>{esc(r.justification)}</div>")
    if c.status in ACTIVE and can(ctx, "approval.request"):
        with st.form(f"approval_{c.id}"):
            st.markdown("**Request approval for a restricted action**")
            action = st.selectbox("Action", sorted(RESTRICTED_ACTIONS), format_func=lambda a: a.replace("_", " "))
            entity_key = RESTRICTED_ACTIONS[action]
            options = d.entities.get(entity_key, []) if entity_key else []
            targets = st.multiselect("Targets (from the case's alerts)", options) if options else []
            justification = st.text_area("Justification (required)", height=80)
            if st.form_submit_button("Request approval"):
                _, approval_service = services(ctx)
                perform(lambda: approval_service.request(ctx.principal, c.id, action, justification=justification,
                                                         params={"targets": targets}),
                        "Approval requested. Nothing has been executed; a Lead must decide.")


def audit_tab(d: queries.CaseDetail) -> None:
    if not d.audit:
        st.caption("No audit events for this case.")
        return
    frame = pd.DataFrame([{"Time": fmt_time(a.created_at), "Actor": a.actor, "Role": a.actor_role, "Action": a.action,
                           "Outcome": a.outcome, "Detail": a.detail_json[:300]} for a in d.audit])
    st.dataframe(frame, hide_index=True, width="stretch",
                 column_config={"Outcome": chip_column(frame, "Outcome", status_color, width="small")})
    st.caption("Entries are hash-chained; verify the chain from Integrations & Health.")


def export_tab(ctx: Context, d: queries.CaseDetail) -> None:
    c = d.case
    st.caption("The export contains the case details, disposition, attached alerts, timeline, tasks, evidence and approvals. "
               "Preparing it is recorded in the audit trail. CSV cells that a spreadsheet would run as formulas are neutralized.")
    key = f"export_{c.id}"
    if st.button("Prepare export", key=f"prepare_{c.id}"):
        try:
            st.session_state[key] = export_case(ctx.database, ctx.principal, c.id, now=ctx.now())
        except SERVICE_ERRORS as error:
            st.error(f"Not done: {error}")
    prepared = st.session_state.get(key)
    if prepared is not None:
        cols = st.columns(2)
        cols[0].download_button("Download report (JSON)", prepared.json_bytes, f"{prepared.file_stem}.json", "application/json",
                                width="stretch")
        cols[1].download_button("Download alerts (CSV)", prepared.csv_bytes, f"{prepared.file_stem}.csv", "text/csv",
                                width="stretch")
