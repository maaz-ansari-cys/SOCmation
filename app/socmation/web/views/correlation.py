"""C. Correlation Explorer: the M3 correlation groups as stored. No correlation logic runs here."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from socmation.cases.service import CaseService
from socmation.web import queries
from socmation.web.context import Context
from socmation.web.theme import (
    DASH,
    chip_column,
    correlation_key_label,
    fmt_time,
    model_color,
    priority_badge,
    priority_color,
    text_or_dash,
)
from socmation.web.views.alerts import ml_label
from socmation.web.views.common import can, go, header, json_value, pager, pager_controls, perform


def render(ctx: Context) -> None:
    header("Correlation Explorer",
           "Groups formed by M3 correlation: alerts sharing a correlation key inside a fixed time window. "
           "Duplicates are linked to their original and are not group members.")
    c1, c2 = st.columns([3, 1])
    text = c1.text_input("Filter by correlation key", key="cf_text", placeholder="e.g. 001, 203.0.113.9 or sshd",
                         help="Matches the stored key text, so any agent, address or rule-group value works.")
    multi = c2.toggle("Keyed groups only", value=True, key="cf_multi",
                      help="Hide single-alert groups for alerts without a complete correlation key.")
    if st.session_state.get("_cf_last") != (text, multi):
        st.session_state["_cf_last"] = (text, multi)
        st.session_state["groups_page"] = 1
    page, size = pager("groups", 10**9)
    with ctx.database.read() as session:
        result = queries.group_page(session, text=text or "", multi_only=multi, page=page, size=st.session_state.get("groups_size", 25))
    st.session_state["groups_page"] = result.page
    if not result.total:
        st.info("No correlation groups match." if text else "No correlation groups yet. The worker correlates alerts after ingestion.")
        return
    frame = pd.DataFrame([{
        "Group": r.group.id, "Highest priority": r.top_priority or DASH, "Alerts": r.group.alert_count,
        "Duplicates": r.duplicates, "Correlation basis": correlation_key_label(r.group.correlation_key),
        "First seen": fmt_time(r.group.first_seen), "Last activity": fmt_time(r.group.last_activity),
        "Window": f"{fmt_time(r.group.window_start)} - {fmt_time(r.group.window_end)}",
        "Agents": text_or_dash(", ".join(r.agents)), "Sources": text_or_dash(", ".join(r.sources)),
        "Cases": text_or_dash(", ".join(f"C-{c}" for c in r.cases)),
    } for r in result.rows])
    top = max([1, *frame["Alerts"].tolist()])
    event = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                         key="groups_table", column_config={
                             "Group": st.column_config.NumberColumn(pinned=True, width="small", format="%d"),
                             "Highest priority": chip_column(frame, "Highest priority", priority_color, solid=True, width="small"),
                             "Alerts": st.column_config.ProgressColumn(format="%d", min_value=0, max_value=top, width="small",
                                                                       help="Distinct alerts in the group"),
                             "Cases": chip_column(frame, "Cases", lambda v: "blue", width="small"),
                             "Correlation basis": st.column_config.TextColumn(width="large",
                                                                              help="Readable form of the stored key"),
                             "Window": st.column_config.TextColumn(width="medium"),
                         })
    pager_controls("groups", result.page, result.pages, result.total, size_options=(10, 25, 50))
    if event and event.selection and event.selection.rows:
        st.session_state["selected_group"] = int(frame.iloc[event.selection.rows[0]]["Group"])
    group_id = st.session_state.get("selected_group")
    if group_id:
        detail(ctx, group_id)
    else:
        st.caption("Select a group to see its alerts.")


def detail(ctx: Context, group_id: int) -> None:
    with ctx.database.read() as session:
        group = session.get(queries.AlertGroup, group_id)
        if group is None:
            st.warning(f"Group {group_id} does not exist.")
            st.session_state.pop("selected_group", None)
            return
        members = queries.group_members(session, group_id)
        duplicates = queries.group_duplicates(session, group_id)
        active = queries.active_case_for_key(session, group.correlation_key)
        linked = list(session.execute(queries.select(queries.CaseGroup.case_id).where(queries.CaseGroup.group_id == group_id)).scalars())
    with st.container(border=True):
        st.subheader(f"Group {group.id}")
        best = min((m.priority for m in members if m.priority), default=None)
        st.markdown(f"{priority_badge(best)} :blue-badge[{len(members)} distinct alert(s)] "
                    + (f":orange-badge[{len(duplicates)} duplicate(s)] " if duplicates else ":gray-badge[no duplicates] ")
                    + (" ".join(f":violet-badge[case C-{c}]" for c in linked) if linked else ":gray-badge[no case]"))
        strategy = json_value(group.key_strategy_json, None)
        st.markdown(f"**Correlation basis:** {correlation_key_label(group.correlation_key)}")
        if group.correlation_key:
            with st.expander("Stored correlation key"):
                st.code(group.correlation_key, language=None)
                if strategy:
                    st.caption(f"Key fields: {', '.join(strategy)}")
        st.caption(f"Window {fmt_time(group.window_start)} to {fmt_time(group.window_end)} · first seen "
                   f"{fmt_time(group.first_seen)} · last activity {fmt_time(group.last_activity)} · configuration "
                   f"`{group.config_version[:12]}`")
        st.markdown("**Distinct alerts, in time order**")
        frame = pd.DataFrame([{
            "Time": fmt_time(m.time), "Priority": m.priority or DASH, "Rule": text_or_dash(m.rule_id),
            "Description": text_or_dash(m.description), "Agent": m.agent, "Source IP": text_or_dash(m.src_ip),
            "Model": ml_label(m), "Case": f"C-{m.case_id}" if m.case_id else DASH, "uid": m.alert_uid,
        } for m in members])
        pick = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                            key=f"group_members_{group_id}", column_order=[c for c in frame.columns if c != "uid"],
                            column_config={"Priority": chip_column(frame, "Priority", priority_color, solid=True, width="small"),
                                           "Model": chip_column(frame, "Model", model_color),
                                           "Case": chip_column(frame, "Case", lambda v: "blue", width="small")})
        if pick and pick.selection and pick.selection.rows:
            go(ctx, "alerts", selected_alert=frame.iloc[pick.selection.rows[0]]["uid"])
        if duplicates:
            st.markdown(f"**{len(duplicates)} duplicate(s)** linked to members (not counted as distinct alerts)")
            st.dataframe(pd.DataFrame([{"Duplicate": d, "Original": o, "Ingested": fmt_time(t)} for d, o, t in duplicates]),
                         hide_index=True, width="stretch")
        if linked:
            st.markdown("Linked cases: " + ", ".join(f"C-{c}" for c in linked))
            if st.button(f"Open case C-{linked[-1]}", key="group_open_case"):
                go(ctx, "cases", selected_case=linked[-1])
        promote(ctx, group, members, active)


def promote(ctx: Context, group, members, active) -> None:
    if not can(ctx, "case.create"):
        return
    unattached = [m for m in members if not m.case_id and not m.duplicate_of]
    if active is not None:
        st.caption(f"Case C-{active.id} is already active for this correlation key; the case engine attaches new alerts to it.")
        return
    if not unattached:
        st.caption("Every alert in this group already belongs to a case.")
        return
    best = min((m.priority for m in unattached if m.priority), default="P3")
    with st.form(f"promote_{group.id}"):
        st.markdown(f"**Promote to case** ({len(unattached)} unattached alert(s))")
        basis = correlation_key_label(group.correlation_key) if group.correlation_key else f"group {group.id}"
        title = st.text_input("Title", value=f"Correlated activity: {basis}"[:200])
        prio = st.selectbox("Priority", ["P1", "P2", "P3", "P4"], index=["P1", "P2", "P3", "P4"].index(best))
        st.markdown(f"Suggested from the group's highest alert priority: {priority_badge(best)}")
        reason = st.text_input("Reason", placeholder="why this group needs a case")
        if st.form_submit_button("Create case from group"):
            service = CaseService(ctx.database, checklists=ctx.settings.checklists)
            perform(lambda: service.create_case(ctx.principal, title=title, priority=prio,
                                                reason=reason.strip() or f"promoted from correlation group {group.id}",
                                                alert_uids=tuple(m.alert_uid for m in unattached),
                                                correlation_key=group.correlation_key),
                    "Case created from the correlation group.")
