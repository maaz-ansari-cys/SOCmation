"""G. Reports & Operational Analytics: aggregates computed from the database. Empty data stays empty."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from socmation.web import queries
from socmation.web.context import Context
from socmation.web.theme import (
    ML_NOTICE,
    VIS_SERIES,
    bar_chart,
    chip_column,
    donut_chart,
    fmt_time,
    note_html,
    palette,
    priority_bar_html,
    status_color,
)
from socmation.web.views.common import header

PERIODS = {"Last 7 days": 7, "Last 30 days": 30, "Last 90 days": 90, "All stored data": None}
SOURCE_COLOR = {"Wazuh Indexer": VIS_SERIES[0], "Historical import": VIS_SERIES[1], "Other": VIS_SERIES[6]}


def daily_frame(volume, since, now) -> pd.DataFrame:
    """Alerts per day and source on a continuous calendar: every day of the period is a row (0 when nothing was
    stored), so one busy day is drawn as one narrow bar rather than filling the chart."""
    frame = pd.DataFrame(volume, columns=["day", "source", "alerts"]).pivot_table(
        index="day", columns="source", values="alerts", aggfunc="sum", fill_value=0)
    frame.index = pd.to_datetime(frame.index)
    start = pd.Timestamp(since.date()) if since else frame.index.min()
    end = max(pd.Timestamp(now.date()) if since else frame.index.max(), frame.index.max())
    frame = frame.reindex(pd.date_range(start, end, freq="D"), fill_value=0)
    frame.index = frame.index.strftime("%Y-%m-%d")
    frame.index.name = "day"
    return frame


def render(ctx: Context) -> None:
    header("Reports & Operational Analytics",
           "Computed from stored records at page load. Charts show only what was recorded; nothing is extrapolated.")
    now = ctx.now()
    period = st.selectbox("Alert volume period", list(PERIODS), index=1, key="report_period")
    since = queries.since_days(now, PERIODS[period])
    with ctx.database.read() as session:
        volume = queries.alert_volume(session, since)
        provenance = queries.provenance_summary(session)
        o = queries.overview(session, ctx.settings, now)
        coverage = queries.coverage_histogram(session)
        dispositions = queries.case_dispositions(session)
        times = queries.decision_times(session)
        outcomes = queries.action_outcomes(session)
        approvals = queries.approvals(session, now, status="all", limit=10_000)
        workload = queries.analyst_workload(session)
    st.caption(f"Report time {fmt_time(now)}. Alert volume uses the event time (ingest time when the source had none), "
               f"{'from ' + fmt_time(since) if since else 'over all stored data'}.")

    with st.container(border=True):
        st.subheader("Data provenance")
        if provenance:
            st.dataframe(pd.DataFrame([{"Source": k, "Alerts": c, "Earliest": fmt_time(a), "Latest": fmt_time(b)}
                                       for k, c, a, b in provenance]), hide_index=True, width="stretch")
        else:
            st.caption("No alerts stored.")

    with st.container(border=True):
        st.subheader("Alert volume")
        if volume:
            frame = daily_frame(volume, since, now)
            bar_chart(frame, [SOURCE_COLOR.get(c, VIS_SERIES[6]) for c in frame.columns], height=240,
                      x_title="Day (event time, UTC)", y_title="Alerts")
            st.caption("Every day of the period is shown; a day without a bar had no stored alerts.")
        else:
            st.info("No alerts in this period.")

    left, right = st.columns(2, gap="medium")
    with left:
        hexes = palette()
        with st.container(border=True):
            st.subheader("Priority distribution")
            donut_chart([(p, o.priority.get(p, 0), hexes[p.lower()]) for p in ("P1", "P2", "P3", "P4")])
            st.html(priority_bar_html(o.priority))
        with st.container(border=True):
            st.subheader("Model coverage")
            donut_chart([("In distribution", o.in_distribution, hexes["teal"]),
                         ("Out of distribution", o.out_of_distribution, hexes["ml"]),
                         ("Not scoreable", o.not_scoreable, hexes["p2"]),
                         ("Not yet assessed", o.unassessed, hexes["none"])], center=str(o.total_alerts))
            assessed = o.assessed or 1
            st.dataframe(pd.DataFrame([
                {"Outcome": "In distribution (model contributes)", "Alerts": o.in_distribution,
                 "Share": f"{100 * o.in_distribution / assessed:.1f}%"},
                {"Outcome": "Out of distribution (model excluded)", "Alerts": o.out_of_distribution,
                 "Share": f"{100 * o.out_of_distribution / assessed:.1f}%"},
                {"Outcome": "Not scoreable (models not run)", "Alerts": o.not_scoreable,
                 "Share": f"{100 * o.not_scoreable / assessed:.1f}%"},
                {"Outcome": "Not yet assessed", "Alerts": o.unassessed, "Share": ""},
            ]), hide_index=True, width="stretch")
            if coverage:
                st.caption("Feature coverage of scored alerts (features recognised, out of 5; 5 is in distribution):")
                bar_chart(pd.Series(coverage, name="alerts").sort_index().rename_axis("features").to_frame(),
                          [hexes["teal"]], height=170, x_title="Features recognised (of 5)", y_title="Alerts")
            st.html(note_html(ML_NOTICE, "ml", "Model outputs"))
    with right:
        with st.container(border=True):
            st.subheader("Case workload and lifecycle")
            if o.cases_by_status:
                frame = pd.DataFrame([{"Status": k, "Cases": v} for k, v in sorted(o.cases_by_status.items())])
                st.dataframe(frame, hide_index=True, width="stretch",
                             column_config={"Status": chip_column(frame, "Status", status_color)})
                st.dataframe(pd.DataFrame([{"Disposition": k, "Cases": v} for k, v in sorted(dispositions.items())]),
                             hide_index=True, width="stretch")
            else:
                st.info("No cases recorded.")
        with st.container(border=True):
            st.subheader("Workflow outcomes")
            if outcomes:
                frame = pd.DataFrame([{"Risk class": r, "Outcome": s, "Action runs": c}
                                      for (r, s), c in sorted(outcomes.items())])
                st.dataframe(frame, hide_index=True, width="stretch", column_config={
                    "Outcome": chip_column(frame, "Outcome",
                                           lambda v: {"executed": "green", "approval_requested": "orange",
                                                      "failed": "red"}.get(v, "gray"))})
            else:
                st.info("No playbook actions recorded.")
            if approvals:
                counts = pd.Series([a.request.status for a in approvals]).value_counts()
                st.dataframe(counts.rename_axis("Approval status").reset_index(name="Requests"), hide_index=True,
                             width="stretch")
            st.caption("Restricted (class D) actions are never executed by SOCmation; approval creates a manual task.")

    with st.container(border=True):
        if st.session_state.pop("reports_section", None) == "decision":
            st.info("Opened from the Decision Room: Speed and workflow.")
        st.subheader("Decision time and analyst workload", anchor="decision")
        if times.count:
            cols = st.columns(3)
            cols[0].metric("Decisions recorded", times.count)
            cols[1].metric("Median time to decision", f"{times.median_minutes:.0f} min")
            cols[2].metric("90th percentile", f"{times.p90_minutes:.0f} min")
            st.dataframe(pd.DataFrame([{"Priority": p, "Decisions": n, "Median minutes": round(m, 1)}
                                       for p, (n, m) in times.by_priority.items()]), hide_index=True, width="stretch")
            st.caption("Time from case creation to its first resolution, from the case transition history.")
        else:
            st.info("No decisions recorded yet: no case has been resolved, so no decision time can be reported.")
        if workload:
            st.dataframe(pd.DataFrame(workload, columns=["Analyst", "Active cases assigned", "Status changes", "Tasks completed"]),
                         hide_index=True, width="stretch")
        else:
            st.caption("No analyst case activity recorded.")
