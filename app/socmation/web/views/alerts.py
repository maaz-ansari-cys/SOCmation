"""B. Alert Queue & Investigation: filtered, paginated alerts with an investigation panel."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from socmation.cases.service import CaseService
from socmation.web import queries
from socmation.web.context import Context
from socmation.web.theme import (
    DASH,
    ML_NOTICE,
    OOD_NOTICE,
    badge_color,
    chip_column,
    correlation_key_label,
    esc,
    fmt_time,
    level_color,
    model_color,
    note_html,
    pill,
    priority_badge,
    priority_color,
    segments_html,
    share,
    text_or_dash,
)
from socmation.web.views.common import can, go, header, json_value, pager, pager_controls, perform, raw_json

SCORING = {"Any": "any", "Scored": "scored", "Not scoreable": "not_scoreable", "Not yet assessed": "unassessed"}
DISTRIBUTION = {"Any": "any", "In distribution": "in", "Out of distribution": "ood"}
DUPLICATES = {"Any": "any", "Hide duplicates": "hide", "Only duplicates": "only"}
CASE_LINK = {"Any": "any", "In a case": "linked", "Not in a case": "unlinked"}
SORT = {"Newest first": "newest", "Oldest first": "oldest", "Highest priority": "priority"}
FACTOR_NAMES = {"wazuh_severity": "Wazuh severity", "model_score": "Model score", "mitre_technique": "MITRE technique",
                "asset_criticality": "Asset criticality", "group_size": "Correlation group size"}


def ml_label(row: queries.AlertRow) -> str:
    if row.scoring_status is None:
        return "not yet assessed"
    if row.scoring_status == "not_scoreable":
        return "not scoreable"
    probability = f"{row.probability:.2f}" if row.probability is not None else "-"
    return f"{probability} (OOD, excluded)" if not row.in_distribution else f"{probability} in distribution"


def coverage_line(c: queries.Coverage) -> str:
    """Model coverage over the latest assessment per alert; the denominator is the assessed alerts."""
    if not c.assessed:
        return f"Model coverage: no assessed alerts yet ({c.total_alerts} stored)."
    return (f"Model coverage (latest assessment per alert, {c.assessed} of {c.total_alerts} stored alerts assessed): "
            f"out of distribution {c.out_of_distribution} ({share(c.out_of_distribution, c.assessed)}), "
            f"in distribution {c.in_distribution} ({share(c.in_distribution, c.assessed)}), "
            f"not scoreable {c.not_scoreable} ({share(c.not_scoreable, c.assessed)}).")


def filters_from_state(agents: list[str]) -> queries.AlertFilters:
    with st.container(border=True):
        c1, c2, c3, c4 = st.columns([2.2, 1.4, 1, 1])
        text = c1.text_input("Search", key="af_text", placeholder="description, IP, user, agent, rule id, alert uid")
        priorities = c2.pills("Priority", ["P1", "P2", "P3", "P4"], selection_mode="multi", key="af_prio")
        agent = c3.selectbox("Agent", ["All agents"] + agents, key="af_agent")
        sort = c4.selectbox("Sort", list(SORT), key="af_sort")
        d1, d2, d3, d4, d5, d6 = st.columns(6)
        rule_id = d1.text_input("Rule id", key="af_rule", placeholder="e.g. 5760")
        rule_group = d2.text_input("Rule group", key="af_group", placeholder="e.g. sshd")
        scoring = d3.selectbox("Model assessment", list(SCORING), key="af_scoring")
        distribution = d4.selectbox("Distribution", list(DISTRIBUTION), key="af_dist")
        duplicates = d5.selectbox("Duplicates", list(DUPLICATES), key="af_dups")
        case_link = d6.selectbox("Case", list(CASE_LINK), key="af_case")
    return queries.AlertFilters(
        text=text or "", priorities=tuple(priorities or ()), agent="" if agent == "All agents" else agent,
        rule_id=rule_id or "", rule_group=rule_group or "", scoring=SCORING[scoring], distribution=DISTRIBUTION[distribution],
        duplicates=DUPLICATES[duplicates], case_link=CASE_LINK[case_link], sort=SORT[sort],
    )


def render(ctx: Context) -> None:
    header("Alert Queue & Investigation",
           "Stored alerts with their latest assessment. Filtering and paging run in the database.")
    with ctx.database.read() as session:
        options = queries.alert_filter_options(session)
        coverage = queries.coverage_summary(session)
    with st.container(border=True):
        st.html(segments_html([
            ("Out of distribution", coverage.out_of_distribution, "var(--socm-ml)"),
            ("In distribution", coverage.in_distribution, "var(--socm-teal)"),
            ("Not scoreable", coverage.not_scoreable, "var(--socm-p2)"),
        ], coverage.assessed, "Model coverage", decimals=1))
        st.html(note_html(coverage_line(coverage), "info", "Coverage")
                + note_html(OOD_NOTICE, "ml", "OOD") + note_html(ML_NOTICE, "ml", "Model outputs"))
    filters = filters_from_state(options["agents"])
    if st.session_state.get("_af_last") != filters:
        st.session_state["_af_last"] = filters
        st.session_state["alerts_page"] = 1
    page, size = pager("alerts", 10**9)
    with ctx.database.read() as session:
        result = queries.alert_page(session, filters, page, size)
    st.session_state["alerts_page"] = result.page
    if not result.total:
        st.info("No alerts match these filters." if filters != queries.AlertFilters() else
                "No alerts have been stored yet. Configure a connector or import a historical file.")
        return
    frame = pd.DataFrame([{
        "Time": fmt_time(r.time), "Priority": r.priority or DASH, "Points": None if r.points is None else round(r.points, 1),
        "Rule": text_or_dash(r.rule_id), "Level": r.rule_level, "Description": text_or_dash(r.description),
        "Agent": r.agent, "Source IP": text_or_dash(r.src_ip), "Model P(class 1)": ml_label(r),
        "Duplicate": "yes" if r.duplicate_of else "no", "Group": r.group_id, "Case": f"C-{r.case_id}" if r.case_id else DASH,
        "uid": r.alert_uid,
    } for r in result.rows])
    columns = {
        "Time": st.column_config.TextColumn(pinned=True, width="medium"),
        "Priority": chip_column(frame, "Priority", priority_color, solid=True, pinned=True, width="small"),
        "Level": st.column_config.ProgressColumn(format="%d", min_value=0, max_value=15, width="small",
                                                 help="Wazuh rule level (0-15)"),
        "Model P(class 1)": chip_column(frame, "Model P(class 1)", model_color),
        "Description": st.column_config.TextColumn(width="large"),
        "Points": st.column_config.ProgressColumn(format="%.1f", min_value=0, max_value=100, width="small",
                                                  help="Priority points (the bar is out of 100)"),
        "Group": st.column_config.NumberColumn(format="%d"),
    }
    event = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                         key="alerts_table", column_order=[c for c in frame.columns if c != "uid"], column_config=columns)
    pager_controls("alerts", result.page, result.pages, result.total)
    selected = event.selection.rows if event and event.selection else []
    if selected:
        st.session_state["selected_alert"] = frame.iloc[selected[0]]["uid"]
    uid = st.session_state.get("selected_alert")
    if uid:
        investigation(ctx, uid)
    else:
        st.caption("Select a row to open the investigation panel.")


def investigation(ctx: Context, uid: str) -> None:
    with ctx.database.read() as session:
        detail = queries.alert_detail(session, uid)
        cases = queries.active_cases_brief(session)
        active_for_key = queries.active_case_for_key(session, detail.group.correlation_key) if detail and detail.group else None
    if detail is None:
        st.warning("The selected alert no longer exists.")
        st.session_state.pop("selected_alert", None)
        return
    a = detail.alert
    with st.container(border=True):
        top = st.columns([4, 1])
        top[0].subheader(a.rule_description or f"Rule {a.rule_id}")
        s = detail.assessment
        model = ("" if s is None else ":orange-badge[not scoreable]" if s.scoring_status == "not_scoreable"
                 else ":violet-badge[out of distribution]" if not s.in_distribution else ":green-badge[in distribution]")
        level = (f":{badge_color(level_color(str(a.rule_level)))}-badge[level {a.rule_level}]"
                 if a.rule_level is not None else "")
        top[0].markdown(f"{priority_badge(s.priority if s else None)} {level} {model} "
                        f"`{a.alert_uid}` · {fmt_time(a.event_timestamp)}")
        if top[1].button("Close panel", key="alert_close"):
            st.session_state.pop("selected_alert", None)
            st.rerun()
        tabs = st.tabs(["Telemetry", "Model assessment", "Priority", "Relationships", "Raw event", "Actions"])
        with tabs[0]:
            telemetry(detail)
        with tabs[1]:
            assessment(detail)
        with tabs[2]:
            priority(detail)
        with tabs[3]:
            relationships(ctx, detail)
        with tabs[4]:
            st.caption("The original record exactly as stored; rendered as text, never executed.")
            raw_json(a.raw_record)
        with tabs[5]:
            actions(ctx, detail, cases, active_for_key)


def telemetry(d: queries.AlertDetail) -> None:
    a = d.alert
    run = d.ingestion_run
    if run is None:
        origin = ("Unknown origin", "neutral")
    elif run.source_system == "wazuh_indexer":
        origin = ("Wazuh Indexer connector", "info")
    else:
        origin = (f"Historical import ({run.source_format or run.source_system})", "neutral")
    st.html(f"{pill(origin[0], origin[1])} <span class='socm-legend'>mapping {esc(a.mapping_version)} &middot; "
            f"ingested {esc(fmt_time(a.ingested_at))}</span>")
    rows = [("Source", f"{a.source_system} · {a.source_index}"), ("Document id", a.source_doc_id),
            ("Wazuh alert id", a.wazuh_alert_id), ("Agent", " / ".join(x for x in (a.agent_id, a.agent_name, a.agent_ip) if x)),
            ("Rule", f"{a.rule_id} (level {a.rule_level})"), ("Rule groups", ", ".join(json_value(a.rule_groups_json, []))),
            ("Decoder", a.decoder), ("Protocol", a.protocol), ("Location", a.location),
            ("Source IP / user", " / ".join(x for x in (a.src_ip, a.src_user) if x)),
            ("Destination IP / user", " / ".join(x for x in (a.dst_ip, a.dst_user) if x))]
    st.dataframe(pd.DataFrame([{"Field": k, "Value": text_or_dash(v)} for k, v in rows]),
                 hide_index=True, width="stretch")
    mitre = json_value(a.mitre_ids_json, [])
    raw = json_value(a.raw_record, {}) or {}
    raw_mitre = raw.get("rule", {}).get("mitre", {}) if isinstance(raw.get("rule"), dict) else {}
    ids = mitre or (raw_mitre.get("id") if isinstance(raw_mitre, dict) and isinstance(raw_mitre.get("id"), list) else [])
    if ids:
        names = raw_mitre.get("technique") if isinstance(raw_mitre, dict) else None
        names = [str(n) for n in names] if isinstance(names, list) and len(names) == len(ids) else [""] * len(ids)
        st.markdown("**MITRE ATT&CK** (from the source record)")
        st.dataframe(pd.DataFrame({"Technique id": [str(i) for i in ids], "Technique": names}), hide_index=True,
                     width="stretch")
        tactics = raw_mitre.get("tactic") if isinstance(raw_mitre, dict) else None
        if isinstance(tactics, list) and tactics:
            st.caption("Tactics: " + ", ".join(map(str, tactics)))
    else:
        st.caption("No MITRE information on this alert.")
    if d.issues:
        st.markdown("**Normalization issues** (value kept in the raw record; field left empty)")
        st.dataframe(pd.DataFrame([{"Field": i.field, "Source field": i.source_field, "Code": i.code, "Message": i.message,
                                    "Affects scoring": i.affects_scoring} for i in d.issues]), hide_index=True,
                     width="stretch")
    if d.enrichments:
        st.markdown("**Enrichment** (authorized local sources only)")
        st.dataframe(pd.DataFrame([{"Source": e.source, "Attribute": e.attribute, "Value": e.value} for e in d.enrichments]),
                     hide_index=True, width="stretch")


def assessment(d: queries.AlertDetail) -> None:
    s = d.assessment
    st.info(ML_NOTICE)
    if s is None:
        st.warning("This alert has not been assessed yet. The worker assesses new alerts after correlation.")
        return
    st.caption(f"Assessed {fmt_time(s.assessed_at)} · model set `{s.model_set_id[:12]}` · {d.history} assessment(s) kept")
    if s.scoring_status == "not_scoreable":
        st.error("Not scoreable: a model feature could not be used, so no model was run. "
                 "Priority uses Wazuh severity and MITRE only.")
        for reason in json_value(s.not_scoreable_reasons_json, []):
            st.markdown(f"- {reason if isinstance(reason, str) else reason}")
        return
    if not s.in_distribution:
        st.warning(f"Out of distribution (feature coverage {s.coverage}/5). The model output is shown but is excluded "
                   "from priority, because the input is unlike the training data.")
    else:
        st.success(f"In distribution (feature coverage {s.coverage}/5). The primary model's output contributes to priority.")
    st.dataframe(pd.DataFrame([{
        "Model": p.model_name + (" (primary)" if p.is_primary else ""), "P(class 1)": round(p.probability, 4),
        "Decision": f"class {p.decision}", "Artifact": p.artifact_sha256[:12],
    } for p in d.predictions]), hide_index=True, width="stretch")
    agree = "agree" if s.models_agree else f"disagree ({', '.join(json_value(s.disagreeing_models_json, []))})"
    st.caption(f"Models {agree}; probability spread {s.score_spread:.3f}." if s.score_spread is not None else f"Models {agree}.")
    detail = json_value(s.coverage_detail_json, {})
    if detail:
        with st.expander("Coverage detail"):
            st.json(detail)


def priority(d: queries.AlertDetail) -> None:
    s = d.assessment
    if s is None:
        st.caption("No assessment yet.")
        return
    breakdown = json_value(s.priority_breakdown_json, {}) or {}
    st.markdown(f"{priority_badge(s.priority)} **{s.priority_points:.1f} points** · queue `{s.queue}`")
    factors = breakdown.get("factors", [])
    if factors:
        st.dataframe(pd.DataFrame([{
            "Factor": FACTOR_NAMES.get(f.get("name"), f.get("name")), "Applied": "yes" if f.get("applied") else "no",
            "Points": round(float(f.get("points", 0)), 2), "Reason": f.get("reason", ""),
        } for f in factors]), hide_index=True, width="stretch")
    thresholds = breakdown.get("thresholds", {})
    if thresholds:
        st.caption("Thresholds: " + ", ".join(f"{k} at {v:g}" for k, v in thresholds.items()) + "; anything lower is P4. "
                   "Points only add, so no factor lowers priority.")
    if breakdown.get("queue_reason"):
        st.caption(f"Queue: {breakdown['queue_reason']}")


def relationships(ctx: Context, d: queries.AlertDetail) -> None:
    p = d.processing
    if p is None:
        st.caption("Not yet processed by duplicate suppression and correlation.")
    else:
        st.markdown(f"- Duplicate check: **{p.dedup_status}**" + (f" ({p.dedup_reason})" if p.dedup_reason else ""))
        st.markdown(f"- Correlation: **{p.group_status}**" + (f" ({p.correlation_reason})" if p.correlation_reason else ""))
        st.markdown(f"- Reference time basis: `{p.time_basis}`")
    if d.duplicate_of is not None:
        st.markdown(f"Duplicate of `{d.duplicate_of.alert_uid}` ({fmt_time(d.duplicate_of.event_timestamp)})")
        if st.button("Open the original alert", key="rel_original"):
            st.session_state["selected_alert"] = d.duplicate_of.alert_uid
            st.rerun()
    if d.duplicates:
        st.markdown(f"{len(d.duplicates)} duplicate(s) linked to this alert; occurrence count {d.alert.occurrence_count}.")
    if d.group is not None:
        st.markdown(f"Correlation group **{d.group.id}** with {d.group_size} alert(s): "
                    f"{correlation_key_label(d.group.correlation_key)}")
        if d.group.correlation_key:
            with st.expander("Stored correlation key"):
                st.code(d.group.correlation_key, language=None)
        if st.button("Open in Correlation Explorer", key="rel_group"):
            go(ctx, "correlation", selected_group=d.group.id)
    if d.case_id:
        st.markdown(f"Attached to case **C-{d.case_id}**.")
        if st.button("Open the case", key="rel_case"):
            go(ctx, "cases", selected_case=d.case_id)
    elif d.evaluation is not None:
        st.caption(f"Case engine: {d.evaluation.outcome.replace('_', ' ')} ({d.evaluation.reason})")


def actions(ctx: Context, d: queries.AlertDetail, cases, active_for_key) -> None:
    principal = ctx.principal
    service = CaseService(ctx.database, checklists=ctx.settings.checklists)
    if d.case_id:
        st.caption(f"This alert already belongs to case C-{d.case_id}; an alert belongs to at most one case.")
        return
    if can(ctx, "case.attach_alert") and cases:
        with st.form("attach_alert"):
            st.markdown("**Attach to an active case**")
            labels = {f"C-{cid} [{prio}] {title}": cid for cid, prio, title in cases}
            choice = st.selectbox("Case", list(labels))
            reason = st.text_input("Reason", placeholder="why this alert belongs to the case")
            if st.form_submit_button("Attach alert"):
                perform(lambda: service.attach_alert(principal, labels[choice], d.alert.alert_uid, reason=reason.strip() or "attached by analyst"),
                        f"Alert attached to case C-{labels[choice]}.")
    elif not cases:
        st.caption("No active case to attach to.")
    if can(ctx, "case.create"):
        with st.form("case_from_alert"):
            st.markdown("**Open a new case from this alert**")
            title = st.text_input("Title", value=d.alert.rule_description or f"Rule {d.alert.rule_id}")
            default = d.assessment.priority if d.assessment else "P3"
            prio = st.selectbox("Priority", ["P1", "P2", "P3", "P4"], index=["P1", "P2", "P3", "P4"].index(default))
            key = d.group.correlation_key if d.group is not None else None
            use_key = False
            if key and active_for_key is None:
                use_key = st.checkbox(f"Track this correlation key on the case ({correlation_key_label(key)})", value=True,
                                      help="Later alerts with the same key then attach to this case automatically.")
            elif key:
                st.caption(f"Case C-{active_for_key.id} is already active for this correlation key; attach to it instead.")
            reason = st.text_input("Reason", placeholder="why this needs a case")
            if st.form_submit_button("Create case"):
                perform(lambda: service.create_case(principal, title=title, priority=prio, reason=reason.strip() or "opened from alert",
                                                    alert_uids=(d.alert.alert_uid,), correlation_key=key if use_key else None),
                        "Case created.")
