"""Read-only queries for the Analyst UI (M7). SELECT statements only; every write goes through the services.

All lists are paginated in SQL (``LIMIT``/``OFFSET`` with a separate count), so
the UI never loads the whole alert table. "Latest assessment" means the
assessment row with the highest id for an alert (an alert can have several when
the model set or priority configuration changes); earlier rows are kept by M2.
Dataset label tables are never read here.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import String, and_, case, cast, func, literal, or_, select
from sqlalchemy.orm import aliased

from socmation.cases.evidence import case_entities, case_timeline, verify_case_evidence
from socmation.cases.lifecycle import ACTIVE, TRANSITIONS
from socmation.cases.tasks import tasks_of
from socmation.config.settings import PriorityConfig, Settings
from socmation.persistence.models import (
    ActionRun,
    Alert,
    AlertAssessment,
    AlertEnrichment,
    AlertGroup,
    AlertNormalizationIssue,
    AlertProcessing,
    ApprovalRequest,
    AuditEvent,
    Case,
    CaseAlert,
    CaseEvaluation,
    CaseEvidence,
    CaseGroup,
    CaseTask,
    CaseTransition,
    ConnectorRejection,
    DomainEvent,
    IngestionRejection,
    IngestionRun,
    MlPrediction,
    PlaybookRun,
    User,
    WazuhAgent,
)

PRIORITIES = ("P1", "P2", "P3", "P4")
FILE_SOURCES = ("csv", "wazuh_file")
MISSING = "\u2014"  # display placeholder for missing text in UI rows (stored values are unchanged)


def _latest_assessment():
    latest_id = (
        select(func.max(AlertAssessment.id)).where(AlertAssessment.alert_uid == Alert.alert_uid)
        .correlate(Alert).scalar_subquery()
    )
    la = aliased(AlertAssessment, name="la")
    return la, latest_id


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@dataclass(frozen=True)
class Page:
    rows: list
    total: int
    page: int
    size: int

    @property
    def pages(self) -> int:
        return max(1, -(-self.total // self.size))


def _page(session, statement, count_statement, page: int, size: int) -> tuple[list, int, int]:
    total = int(session.scalar(count_statement) or 0)
    pages = max(1, -(-total // size))
    page = min(max(1, page), pages)
    rows = session.execute(statement.limit(size).offset((page - 1) * size)).all()
    return rows, total, page


# ----------------------------------------------------------------------------- overview


@dataclass
class Overview:
    total_alerts: int = 0
    assessed: int = 0
    unassessed: int = 0
    correlated: int = 0
    duplicates: int = 0
    priority: dict[str, int] = field(default_factory=dict)
    scored: int = 0
    in_distribution: int = 0
    out_of_distribution: int = 0
    not_scoreable: int = 0
    awaiting_triage: int = 0
    active_cases: int = 0
    cases_by_status: dict[str, int] = field(default_factory=dict)
    active_by_priority: dict[str, int] = field(default_factory=dict)
    pending_approvals: int = 0
    open_manual_tasks: int = 0
    workflow_backlog: int = 0
    groups: int = 0
    multi_alert_groups: int = 0
    newest_alert_at: datetime | None = None
    stored_alerts: int = 0  # all stored alerts, whatever the window
    window_start: datetime | None = None  # None: alert figures cover all stored alerts


# Command Center reporting windows: key -> (label, length). The window is "alert time >= now - length", where alert
# time is the event timestamp, or the ingest time when the source had none (the same rule as alert_volume).
DASHBOARD_WINDOWS: dict[str, tuple[str, timedelta]] = {
    "24h": ("Last 24 hours", timedelta(hours=24)),
    "7d": ("Last 7 days", timedelta(days=7)),
    "30d": ("Last 30 days", timedelta(days=30)),
}
DEFAULT_WINDOW = "24h"


def window_start(now: datetime, key: str) -> datetime:
    """Start of a Command Center reporting window (UTC, aware). Unknown keys fall back to the default window."""
    _, length = DASHBOARD_WINDOWS.get(key, DASHBOARD_WINDOWS[DEFAULT_WINDOW])
    return now - length


def alert_time():
    """Alert time used for reporting windows: event timestamp, or ingest time when the source had none."""
    return func.coalesce(Alert.event_timestamp, Alert.ingested_at)


def triage_queues(priority: PriorityConfig) -> set[str]:
    """Review queues that need an analyst: the P1-P3 queues and the not-scoreable floor (not the P4 queue)."""
    return {priority.queues.P1, priority.queues.P2, priority.queues.P3, priority.not_scoreable_floor_queue}


def overview(session, settings: Settings, now: datetime, *, since: datetime | None = None) -> Overview:
    """Dashboard figures. With ``since``, the alert-derived figures (alert, assessment, priority, coverage,
    correlation, duplicate and group counts) cover only alerts whose alert time is ``>= since``; every share uses
    denominators from the same window. Current-state figures are never windowed: awaiting triage (the open review
    backlog over all stored alerts), cases, approvals, manual tasks, workflow backlog and the newest stored alert."""
    o = Overview(window_start=since)
    windowed = [] if since is None else [alert_time() >= since]
    o.stored_alerts = int(session.scalar(select(func.count()).select_from(Alert)) or 0)
    if since is None:
        o.total_alerts = o.stored_alerts
        o.assessed = int(session.scalar(select(func.count(func.distinct(AlertAssessment.alert_uid)))) or 0)
        o.correlated = int(session.scalar(select(func.count()).select_from(AlertProcessing)) or 0)
    else:
        o.total_alerts = int(session.scalar(select(func.count()).select_from(Alert).where(*windowed)) or 0)
        o.assessed = int(session.scalar(
            select(func.count(func.distinct(AlertAssessment.alert_uid)))
            .join(Alert, Alert.alert_uid == AlertAssessment.alert_uid).where(*windowed)) or 0)
        o.correlated = int(session.scalar(
            select(func.count()).select_from(AlertProcessing)
            .join(Alert, Alert.alert_uid == AlertProcessing.alert_uid).where(*windowed)) or 0)
    o.unassessed = o.total_alerts - o.assessed
    o.duplicates = int(session.scalar(select(func.count()).where(Alert.is_duplicate_of.is_not(None), *windowed)) or 0)
    o.newest_alert_at = session.scalar(select(func.max(func.coalesce(Alert.event_timestamp, Alert.ingested_at))))
    if isinstance(o.newest_alert_at, str):
        o.newest_alert_at = datetime.fromisoformat(o.newest_alert_at)
    la, latest_id = _latest_assessment()
    # all stored alerts: the triage backlog is current state
    base_all = select(la).join(Alert, Alert.alert_uid == la.alert_uid).where(la.id == latest_id).subquery()
    base = (select(la).join(Alert, Alert.alert_uid == la.alert_uid).where(la.id == latest_id, *windowed).subquery()
            if windowed else base_all)
    for prio, count in session.execute(select(base.c.priority, func.count()).group_by(base.c.priority)):
        o.priority[prio] = count
    for status, in_dist, count in session.execute(
        select(base.c.scoring_status, base.c.in_distribution, func.count()).group_by(base.c.scoring_status, base.c.in_distribution)
    ):
        if status == "not_scoreable":
            o.not_scoreable += count
        else:
            o.scored += count
            if in_dist:
                o.in_distribution += count
            else:
                o.out_of_distribution += count
    attached = select(CaseAlert.alert_uid).where(CaseAlert.alert_uid == base_all.c.alert_uid).exists()
    duplicate = select(Alert.alert_uid).where(Alert.alert_uid == base_all.c.alert_uid,
                                              Alert.is_duplicate_of.is_not(None)).exists()
    o.awaiting_triage = int(session.scalar(
        select(func.count()).select_from(base_all).where(base_all.c.queue.in_(sorted(triage_queues(settings.priority))),
                                                         ~attached, ~duplicate)
    ) or 0)
    for status, count in session.execute(select(Case.status, func.count()).group_by(Case.status)):
        o.cases_by_status[status] = count
    o.active_cases = sum(v for k, v in o.cases_by_status.items() if k in ACTIVE)
    for prio, count in session.execute(
        select(Case.priority, func.count()).where(Case.status.in_(sorted(ACTIVE))).group_by(Case.priority)
    ):
        o.active_by_priority[prio] = count
    o.pending_approvals = int(session.scalar(
        select(func.count()).where(ApprovalRequest.status == "pending", ApprovalRequest.expires_at > now)
    ) or 0)
    o.open_manual_tasks = int(session.scalar(
        select(func.count()).where(CaseTask.origin == "approval", CaseTask.status.in_(["open", "in_progress"]))
    ) or 0)
    o.workflow_backlog = int(session.scalar(select(func.count()).where(DomainEvent.processed_at.is_(None))) or 0)
    if since is None:
        o.groups = int(session.scalar(select(func.count()).select_from(AlertGroup)) or 0)
        o.multi_alert_groups = int(session.scalar(select(func.count()).where(AlertGroup.alert_count > 1)) or 0)
    else:  # groups with at least one alert in the window; "multi-alert" uses the group's stored size
        touched = select(Alert.group_id).where(Alert.group_id.is_not(None), *windowed).distinct().subquery()
        o.groups = int(session.scalar(select(func.count()).select_from(touched)) or 0)
        o.multi_alert_groups = int(session.scalar(
            select(func.count()).select_from(AlertGroup).join(touched, touched.c.group_id == AlertGroup.id)
            .where(AlertGroup.alert_count > 1)) or 0)
    return o


@dataclass(frozen=True)
class Coverage:
    """Latest assessment per alert (same semantics as ``overview``). ``assessed`` is the denominator for shares."""

    total_alerts: int
    assessed: int
    in_distribution: int
    out_of_distribution: int
    not_scoreable: int


def coverage_summary(session) -> Coverage:
    """One grouped query over the latest assessments plus the alert count."""
    la, latest_id = _latest_assessment()
    base = select(la.scoring_status, la.in_distribution).join(Alert, Alert.alert_uid == la.alert_uid) \
        .where(la.id == latest_id).subquery()
    counts = {"in": 0, "ood": 0, "ns": 0}
    for status, in_dist, count in session.execute(
        select(base.c.scoring_status, base.c.in_distribution, func.count()).group_by(base.c.scoring_status,
                                                                                    base.c.in_distribution)
    ):
        counts["ns" if status == "not_scoreable" else ("in" if in_dist else "ood")] += count
    total = int(session.scalar(select(func.count()).select_from(Alert)) or 0)
    return Coverage(total, sum(counts.values()), counts["in"], counts["ood"], counts["ns"])


def recent_activity(session, limit: int = 10) -> list[AuditEvent]:
    return list(session.execute(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)).scalars())


def top_cases(session, limit: int = 3) -> list[Case]:
    order = case(*((Case.priority == p, i) for i, p in enumerate(PRIORITIES)), else_=9)
    return list(session.execute(
        select(Case).where(Case.status.in_(sorted(ACTIVE))).order_by(order, Case.updated_at.desc()).limit(limit)
    ).scalars())


# ----------------------------------------------------------------------------- alert queue


@dataclass(frozen=True)
class AlertFilters:
    text: str = ""
    priorities: tuple[str, ...] = ()
    agent: str = ""
    rule_id: str = ""
    rule_group: str = ""
    scoring: str = "any"  # any | scored | not_scoreable | unassessed
    distribution: str = "any"  # any | in | ood
    duplicates: str = "any"  # any | hide | only
    case_link: str = "any"  # any | linked | unlinked
    sort: str = "newest"  # newest | oldest | priority


@dataclass(frozen=True)
class AlertRow:
    alert_uid: str
    time: datetime | None
    agent: str
    rule_id: str | None
    rule_level: int | None
    description: str | None
    src_ip: str | None
    priority: str | None
    points: float | None
    scoring_status: str | None
    in_distribution: bool | None
    probability: float | None
    queue: str | None
    duplicate_of: str | None
    group_id: int | None
    case_id: int | None


def alert_page(session, filters: AlertFilters, page: int = 1, size: int = 50) -> Page:
    la, latest_id = _latest_assessment()
    pred = aliased(MlPrediction, name="pp")
    moment = func.coalesce(Alert.event_timestamp, Alert.ingested_at)
    columns = (
        Alert.alert_uid, moment.label("moment"), Alert.agent_id, Alert.agent_name, Alert.rule_id, Alert.rule_level,
        Alert.rule_description, Alert.src_ip, la.priority, la.priority_points, la.scoring_status, la.in_distribution,
        pred.probability, la.queue, Alert.is_duplicate_of, Alert.group_id, CaseAlert.case_id,
    )
    joined = (
        select(*columns).select_from(Alert)
        .outerjoin(la, and_(la.alert_uid == Alert.alert_uid, la.id == latest_id))
        .outerjoin(pred, and_(pred.assessment_id == la.id, pred.is_primary.is_(True)))
        .outerjoin(CaseAlert, CaseAlert.alert_uid == Alert.alert_uid)
    )
    conditions = []
    f = filters
    if f.text.strip():
        pattern = _like(f.text.strip())
        conditions.append(or_(*(c.like(pattern, escape="\\") for c in (
            Alert.alert_uid, Alert.rule_description, Alert.src_ip, Alert.dst_ip, Alert.agent_name, Alert.agent_id,
            Alert.src_user, Alert.dst_user, Alert.source_doc_id, Alert.rule_id,
        ))))
    if f.priorities:
        conditions.append(la.priority.in_(list(f.priorities)))
    if f.agent:
        conditions.append(or_(Alert.agent_id == f.agent, Alert.agent_name == f.agent))
    if f.rule_id.strip():
        conditions.append(Alert.rule_id == f.rule_id.strip())
    if f.rule_group.strip():
        conditions.append(Alert.rule_groups_json.like(_like(json.dumps(f.rule_group.strip())), escape="\\"))
    if f.scoring == "unassessed":
        conditions.append(la.id.is_(None))
    elif f.scoring in ("scored", "not_scoreable"):
        conditions.append(la.scoring_status == f.scoring)
    if f.distribution == "in":
        conditions.append(and_(la.scoring_status == "scored", la.in_distribution.is_(True)))
    elif f.distribution == "ood":
        conditions.append(and_(la.scoring_status == "scored", la.in_distribution.is_(False)))
    if f.duplicates == "hide":
        conditions.append(Alert.is_duplicate_of.is_(None))
    elif f.duplicates == "only":
        conditions.append(Alert.is_duplicate_of.is_not(None))
    if f.case_link == "linked":
        conditions.append(CaseAlert.case_id.is_not(None))
    elif f.case_link == "unlinked":
        conditions.append(CaseAlert.case_id.is_(None))
    statement = joined.where(*conditions)
    if f.sort == "oldest":
        statement = statement.order_by(moment.asc(), Alert.alert_uid)
    elif f.sort == "priority":
        rank = case(*((la.priority == p, i) for i, p in enumerate(PRIORITIES)), else_=9)
        statement = statement.order_by(rank, la.priority_points.desc(), moment.desc())
    else:
        statement = statement.order_by(moment.desc(), Alert.alert_uid)
    count_statement = select(func.count()).select_from(joined.where(*conditions).subquery())
    rows, total, page = _page(session, statement, count_statement, page, size)
    result = []
    for r in rows:
        moment_value = datetime.fromisoformat(r.moment) if isinstance(r.moment, str) else r.moment
        result.append(AlertRow(
            r.alert_uid, moment_value, " / ".join(x for x in (r.agent_id, r.agent_name) if x) or MISSING, r.rule_id,
            r.rule_level, r.rule_description, r.src_ip, r.priority, r.priority_points, r.scoring_status,
            r.in_distribution, r.probability, r.queue, r.is_duplicate_of, r.group_id, r.case_id,
        ))
    return Page(result, total, page, size)


def alert_filter_options(session) -> dict[str, list[str]]:
    agents = session.execute(
        select(Alert.agent_id, Alert.agent_name, func.count()).where(Alert.agent_id.is_not(None))
        .group_by(Alert.agent_id, Alert.agent_name).order_by(Alert.agent_id)
    ).all()
    return {"agents": [a for a, _, _ in agents], "agent_labels": [f"{a} {n or ''} ({c})".strip() for a, n, c in agents]}


@dataclass
class AlertDetail:
    alert: Alert
    issues: list[AlertNormalizationIssue]
    assessment: AlertAssessment | None
    predictions: list[MlPrediction]
    history: int
    processing: AlertProcessing | None
    enrichments: list[AlertEnrichment]
    duplicate_of: Alert | None
    duplicates: list[Alert]
    group: AlertGroup | None
    group_size: int
    case_id: int | None
    evaluation: CaseEvaluation | None
    ingestion_run: IngestionRun | None


def alert_detail(session, alert_uid: str) -> AlertDetail | None:
    alert = session.get(Alert, alert_uid)
    if alert is None:
        return None
    assessments = list(session.execute(
        select(AlertAssessment).where(AlertAssessment.alert_uid == alert_uid).order_by(AlertAssessment.id)
    ).scalars())
    latest = assessments[-1] if assessments else None
    predictions = list(session.execute(
        select(MlPrediction).where(MlPrediction.assessment_id == latest.id).order_by(MlPrediction.is_primary.desc(),
                                                                                     MlPrediction.model_name)
    ).scalars()) if latest else []
    group = session.get(AlertGroup, alert.group_id) if alert.group_id is not None else None
    return AlertDetail(
        alert=alert,
        issues=list(session.execute(select(AlertNormalizationIssue).where(AlertNormalizationIssue.alert_uid == alert_uid)
                                    .order_by(AlertNormalizationIssue.id)).scalars()),
        assessment=latest, predictions=predictions, history=len(assessments),
        processing=session.get(AlertProcessing, alert_uid),
        enrichments=list(session.execute(select(AlertEnrichment).where(AlertEnrichment.alert_uid == alert_uid)
                                         .order_by(AlertEnrichment.id)).scalars()),
        duplicate_of=session.get(Alert, alert.is_duplicate_of) if alert.is_duplicate_of else None,
        duplicates=list(session.execute(select(Alert).where(Alert.is_duplicate_of == alert_uid)
                                        .order_by(Alert.ingested_at).limit(50)).scalars()),
        group=group, group_size=group.alert_count if group else 0,
        case_id=session.scalar(select(CaseAlert.case_id).where(CaseAlert.alert_uid == alert_uid)),
        evaluation=session.get(CaseEvaluation, alert_uid),
        ingestion_run=session.get(IngestionRun, alert.ingestion_run_id) if alert.ingestion_run_id else None,
    )


# ----------------------------------------------------------------------------- correlation


@dataclass(frozen=True)
class GroupRow:
    group: AlertGroup
    agents: tuple[str, ...]
    sources: tuple[str, ...]
    duplicates: int
    cases: tuple[int, ...]
    top_priority: str | None


def group_page(session, *, text: str = "", multi_only: bool = True, page: int = 1, size: int = 25) -> Page:
    conditions = []
    if multi_only:
        conditions.append(AlertGroup.correlation_key.is_not(None))
    if text.strip():
        conditions.append(AlertGroup.correlation_key.like(_like(text.strip()), escape="\\"))
    statement = select(AlertGroup).where(*conditions).order_by(AlertGroup.last_activity.desc(), AlertGroup.id.desc())
    rows, total, page = _page(session, statement, select(func.count()).select_from(AlertGroup).where(*conditions), page, size)
    groups = [r[0] for r in rows]
    ids = [g.id for g in groups]
    agents, sources, dups, cases, prio = defaultdict(set), defaultdict(set), Counter(), defaultdict(set), {}
    if ids:
        for gid, agent, src in session.execute(select(Alert.group_id, Alert.agent_id, Alert.src_ip).where(Alert.group_id.in_(ids))):
            if agent:
                agents[gid].add(agent)
            if src:
                sources[gid].add(src)
        member = aliased(Alert)
        for gid, count in session.execute(
            select(member.group_id, func.count()).join(Alert, Alert.is_duplicate_of == member.alert_uid)
            .where(member.group_id.in_(ids)).group_by(member.group_id)
        ):
            dups[gid] = count
        for cid, gid in session.execute(select(CaseGroup.case_id, CaseGroup.group_id).where(CaseGroup.group_id.in_(ids))):
            cases[gid].add(cid)
        la, latest_id = _latest_assessment()
        for gid, best in session.execute(
            select(Alert.group_id, func.min(la.priority)).join(la, and_(la.alert_uid == Alert.alert_uid, la.id == latest_id))
            .where(Alert.group_id.in_(ids)).group_by(Alert.group_id)
        ):
            prio[gid] = best  # "P1" < "P2" < ... as text
    result = [GroupRow(g, tuple(sorted(agents[g.id])), tuple(sorted(sources[g.id])), dups[g.id], tuple(sorted(cases[g.id])),
                       prio.get(g.id)) for g in groups]
    return Page(result, total, page, size)


def group_members(session, group_id: int) -> list[AlertRow]:
    la, latest_id = _latest_assessment()
    pred = aliased(MlPrediction, name="pp")
    moment = func.coalesce(Alert.event_timestamp, Alert.ingested_at)
    rows = session.execute(
        select(Alert.alert_uid, moment.label("moment"), Alert.agent_id, Alert.agent_name, Alert.rule_id, Alert.rule_level,
               Alert.rule_description, Alert.src_ip, la.priority, la.priority_points, la.scoring_status, la.in_distribution,
               pred.probability, la.queue, Alert.is_duplicate_of, Alert.group_id, CaseAlert.case_id)
        .select_from(Alert)
        .outerjoin(la, and_(la.alert_uid == Alert.alert_uid, la.id == latest_id))
        .outerjoin(pred, and_(pred.assessment_id == la.id, pred.is_primary.is_(True)))
        .outerjoin(CaseAlert, CaseAlert.alert_uid == Alert.alert_uid)
        .where(Alert.group_id == group_id).order_by(moment.asc(), Alert.alert_uid)
    ).all()
    return [AlertRow(r.alert_uid, datetime.fromisoformat(r.moment) if isinstance(r.moment, str) else r.moment,
                     " / ".join(x for x in (r.agent_id, r.agent_name) if x) or MISSING, r.rule_id, r.rule_level,
                     r.rule_description, r.src_ip, r.priority, r.priority_points, r.scoring_status, r.in_distribution,
                     r.probability, r.queue, r.is_duplicate_of, r.group_id, r.case_id) for r in rows]


def group_duplicates(session, group_id: int) -> list[tuple[str, str, datetime]]:
    member = aliased(Alert)
    return [tuple(r) for r in session.execute(
        select(Alert.alert_uid, Alert.is_duplicate_of, Alert.ingested_at).join(member, Alert.is_duplicate_of == member.alert_uid)
        .where(member.group_id == group_id).order_by(Alert.ingested_at).limit(200)
    ).all()]


def active_case_for_key(session, key: str | None) -> Case | None:
    if key is None:
        return None
    return session.execute(select(Case).where(Case.correlation_key == key, Case.status.in_(sorted(ACTIVE)))).scalars().first()


# ----------------------------------------------------------------------------- cases


@dataclass(frozen=True)
class CaseFilters:
    status: str = "active"  # active | all | <status>
    priorities: tuple[str, ...] = ()
    assignee: str = "any"  # any | me | unassigned
    text: str = ""


def case_page(session, filters: CaseFilters, *, me: int | None, page: int = 1, size: int = 25) -> Page:
    assignee = aliased(User)
    open_required = (
        select(func.count()).where(CaseTask.case_id == Case.id, CaseTask.required.is_(True),
                                   CaseTask.status.in_(["open", "in_progress"])).correlate(Case).scalar_subquery()
    )
    conditions = []
    if filters.status == "active":
        conditions.append(Case.status.in_(sorted(ACTIVE)))
    elif filters.status != "all":
        conditions.append(Case.status == filters.status)
    if filters.priorities:
        conditions.append(Case.priority.in_(list(filters.priorities)))
    if filters.assignee == "me":
        conditions.append(Case.assignee_id == me)
    elif filters.assignee == "unassigned":
        conditions.append(Case.assignee_id.is_(None))
    if filters.text.strip():
        text = filters.text.strip().lstrip("#")
        title = Case.title.like(_like(text), escape="\\")
        conditions.append(or_(title, Case.id == int(text)) if text.isdigit() else title)
    rank = case(*((Case.priority == p, i) for i, p in enumerate(PRIORITIES)), else_=9)
    statement = (
        select(Case, assignee.username, open_required.label("open_required"))
        .outerjoin(assignee, assignee.id == Case.assignee_id).where(*conditions)
        .order_by(rank, Case.updated_at.desc(), Case.id.desc())
    )
    rows, total, page = _page(session, statement, select(func.count()).select_from(Case).where(*conditions), page, size)
    return Page([(r[0], r[1], r[2]) for r in rows], total, page, size)


@dataclass
class CaseDetail:
    case: Case
    assignee: User | None
    alerts: list[AlertRow]
    timeline: list[dict]
    tasks: list[CaseTask]
    evidence: list[CaseEvidence]
    evidence_checks: dict[int, tuple[bool, str | None]]
    entities: dict[str, list[str]]
    groups: list[int]
    approvals: list[ApprovalRequest]
    audit: list[AuditEvent]
    users: dict[int, str]


def case_detail(session, case_id: int) -> CaseDetail | None:
    case_row = session.get(Case, case_id)
    if case_row is None:
        return None
    uids = list(session.execute(select(CaseAlert.alert_uid).where(CaseAlert.case_id == case_id)).scalars())
    la, latest_id = _latest_assessment()
    pred = aliased(MlPrediction, name="pp")
    moment = func.coalesce(Alert.event_timestamp, Alert.ingested_at)
    rows = session.execute(
        select(Alert.alert_uid, moment.label("moment"), Alert.agent_id, Alert.agent_name, Alert.rule_id, Alert.rule_level,
               Alert.rule_description, Alert.src_ip, la.priority, la.priority_points, la.scoring_status, la.in_distribution,
               pred.probability, la.queue, Alert.is_duplicate_of, Alert.group_id, literal(case_id).label("case_id"))
        .select_from(Alert)
        .outerjoin(la, and_(la.alert_uid == Alert.alert_uid, la.id == latest_id))
        .outerjoin(pred, and_(pred.assessment_id == la.id, pred.is_primary.is_(True)))
        .where(Alert.alert_uid.in_(uids)).order_by(moment.asc())
    ).all() if uids else []
    alerts = [AlertRow(r.alert_uid, datetime.fromisoformat(r.moment) if isinstance(r.moment, str) else r.moment,
                       " / ".join(x for x in (r.agent_id, r.agent_name) if x) or MISSING, r.rule_id, r.rule_level,
                       r.rule_description, r.src_ip, r.priority, r.priority_points, r.scoring_status, r.in_distribution,
                       r.probability, r.queue, r.is_duplicate_of, r.group_id, case_id) for r in rows]
    evidence = list(session.execute(select(CaseEvidence).where(CaseEvidence.case_id == case_id).order_by(CaseEvidence.id)).scalars())
    checks = {c.evidence_id: (c.valid, c.problem) for c in verify_case_evidence(session, case_id)}
    users = dict(session.execute(select(User.id, User.username)).all())
    return CaseDetail(
        case=case_row, assignee=session.get(User, case_row.assignee_id) if case_row.assignee_id else None,
        alerts=alerts, timeline=case_timeline(session, case_id), tasks=tasks_of(session, case_id), evidence=evidence,
        evidence_checks=checks, entities=case_entities(session, case_id),
        groups=list(session.execute(select(CaseGroup.group_id).where(CaseGroup.case_id == case_id)).scalars()),
        approvals=list(session.execute(select(ApprovalRequest).where(ApprovalRequest.case_id == case_id)
                                       .order_by(ApprovalRequest.id.desc())).scalars()),
        audit=list(session.execute(select(AuditEvent).where(AuditEvent.target_type == "case",
                                                            AuditEvent.target_id == str(case_id))
                                   .order_by(AuditEvent.id.desc()).limit(100)).scalars()),
        users=users,
    )


def allowed_transitions(status: str, role: str) -> list[str]:
    """Targets the lifecycle table permits from ``status`` for ``role`` (the service still checks guards)."""
    return [to for (frm, to), roles in TRANSITIONS.items() if frm == status and role in roles and not (frm, to) == ("new", "closed")]


def active_users(session) -> list[User]:
    return list(session.execute(select(User).where(User.is_active.is_(True)).order_by(User.username)).scalars())


def all_users(session) -> list[User]:
    return list(session.execute(select(User).order_by(User.username)).scalars())


def active_cases_brief(session, exclude: int | None = None) -> list[tuple[int, str, str]]:
    conditions = [Case.status.in_(sorted(ACTIVE))]
    if exclude is not None:
        conditions.append(Case.id != exclude)
    return [tuple(r) for r in session.execute(select(Case.id, Case.priority, Case.title).where(*conditions)
                                              .order_by(Case.id.desc()).limit(500)).all()]


# ----------------------------------------------------------------------------- automation


@dataclass(frozen=True)
class ApprovalRow:
    request: ApprovalRequest
    requester: str
    decider: str | None
    task: CaseTask | None
    expired_pending: bool


def approvals(session, now: datetime, *, status: str = "pending", limit: int = 100) -> list[ApprovalRow]:
    conditions = [] if status == "all" else [ApprovalRequest.status == status]
    users = dict(session.execute(select(User.id, User.username)).all())
    rows = []
    for request in session.execute(select(ApprovalRequest).where(*conditions)
                                   .order_by(ApprovalRequest.id.desc()).limit(limit)).scalars():
        task = session.get(CaseTask, request.manual_task_id) if request.manual_task_id else None
        rows.append(ApprovalRow(request, request.requested_by,
                                users.get(request.decided_by_user_id) if request.decided_by_user_id else None, task,
                                request.status == "pending" and request.expires_at <= now))
    return rows


def manual_tasks(session, *, open_only: bool = True, limit: int = 100) -> list[CaseTask]:
    conditions = [CaseTask.origin == "approval"]
    if open_only:
        conditions.append(CaseTask.status.in_(["open", "in_progress"]))
    return list(session.execute(select(CaseTask).where(*conditions).order_by(CaseTask.id.desc()).limit(limit)).scalars())


def playbook_runs(session, *, page: int = 1, size: int = 20, status: str = "any") -> Page:
    conditions = [] if status == "any" else [PlaybookRun.status == status]
    statement = select(PlaybookRun).where(*conditions).order_by(PlaybookRun.id.desc())
    rows, total, page = _page(session, statement, select(func.count()).select_from(PlaybookRun).where(*conditions), page, size)
    runs = [r[0] for r in rows]
    actions = defaultdict(list)
    if runs:
        for action in session.execute(select(ActionRun).where(ActionRun.playbook_run_id.in_([r.id for r in runs]))
                                      .order_by(ActionRun.playbook_run_id, ActionRun.position)).scalars():
            actions[action.playbook_run_id].append(action)
    return Page([(run, actions[run.id]) for run in runs], total, page, size)


def workflow_backlog(session) -> tuple[int, datetime | None]:
    count = int(session.scalar(select(func.count()).where(DomainEvent.processed_at.is_(None))) or 0)
    oldest = session.scalar(select(func.min(DomainEvent.created_at)).where(DomainEvent.processed_at.is_(None)))
    return count, datetime.fromisoformat(oldest) if isinstance(oldest, str) else oldest


def action_outcomes(session) -> dict[tuple[str, str], int]:
    return {(r, s): c for r, s, c in session.execute(
        select(ActionRun.risk_class, ActionRun.status, func.count()).group_by(ActionRun.risk_class, ActionRun.status))}


# ----------------------------------------------------------------------------- health


@dataclass
class WorkerActivity:
    last_connector_attempt: datetime | None
    last_connector_success: datetime | None
    last_correlation: datetime | None
    last_assessment: datetime | None
    last_case_evaluation: datetime | None
    last_event_processed: datetime | None

    @property
    def latest(self) -> datetime | None:
        values = [v for v in vars(self).values() if v is not None]
        return max(values) if values else None


def _dt(value):
    return datetime.fromisoformat(value) if isinstance(value, str) else value


def worker_activity(session) -> WorkerActivity:
    from socmation.persistence.models import ConnectorState

    return WorkerActivity(
        last_connector_attempt=_dt(session.scalar(select(func.max(ConnectorState.last_attempt_at)))),
        last_connector_success=_dt(session.scalar(select(func.max(ConnectorState.last_success_at)))),
        last_correlation=_dt(session.scalar(select(func.max(AlertProcessing.processed_at)))),
        last_assessment=_dt(session.scalar(select(func.max(AlertAssessment.assessed_at)))),
        last_case_evaluation=_dt(session.scalar(select(func.max(CaseEvaluation.evaluated_at)))),
        last_event_processed=_dt(session.scalar(select(func.max(DomainEvent.processed_at)))),
    )


def file_imports(session, limit: int = 50) -> list[IngestionRun]:
    return list(session.execute(select(IngestionRun).where(IngestionRun.source_system.in_(FILE_SOURCES))
                                .order_by(IngestionRun.id.desc()).limit(limit)).scalars())


def indexer_runs(session, limit: int = 20) -> list[IngestionRun]:
    return list(session.execute(select(IngestionRun).where(IngestionRun.source_system == "wazuh_indexer")
                                .order_by(IngestionRun.id.desc()).limit(limit)).scalars())


def rejections(session, limit: int = 50) -> tuple[int, int]:
    return (int(session.scalar(select(func.count()).select_from(IngestionRejection)) or 0),
            int(session.scalar(select(func.count()).select_from(ConnectorRejection)) or 0))


def agents(session) -> list[WazuhAgent]:
    return list(session.execute(select(WazuhAgent).order_by(WazuhAgent.profile_id, WazuhAgent.agent_id)).scalars())


# ----------------------------------------------------------------------------- reports


def _day(column):
    return func.substr(cast(column, String), 1, 10)


def alert_volume(session, since: datetime | None) -> list[tuple[str, str, int]]:
    """(day, source kind, count) by event time, or ingest time when the source had none."""
    moment = func.coalesce(Alert.event_timestamp, Alert.ingested_at)
    kind = case((IngestionRun.source_system == "wazuh_indexer", "Wazuh Indexer"),
                (IngestionRun.source_system.in_(FILE_SOURCES), "Historical import"), else_="Other")
    statement = (select(_day(moment).label("day"), kind.label("kind"), func.count())
                 .select_from(Alert).outerjoin(IngestionRun, IngestionRun.id == Alert.ingestion_run_id)
                 .group_by("day", "kind").order_by("day"))
    if since is not None:
        statement = statement.where(moment >= since)
    return [tuple(r) for r in session.execute(statement).all()]


def provenance_summary(session) -> list[tuple[str, int, datetime | None, datetime | None]]:
    moment = func.coalesce(Alert.event_timestamp, Alert.ingested_at)
    kind = case((IngestionRun.source_system == "wazuh_indexer", "Wazuh Indexer (connector)"),
                (IngestionRun.source_system == "wazuh_file", "Historical import (JSON/JSONL)"),
                (IngestionRun.source_system == "csv", "Historical import (CSV)"), else_="No ingestion run recorded")
    return [(k, c, _dt(a), _dt(b)) for k, c, a, b in session.execute(
        select(kind.label("kind"), func.count(), func.min(moment), func.max(moment)).select_from(Alert)
        .outerjoin(IngestionRun, IngestionRun.id == Alert.ingestion_run_id).group_by("kind"))]


def coverage_histogram(session) -> dict[int, int]:
    la, latest_id = _latest_assessment()
    base = select(la.coverage).join(Alert, Alert.alert_uid == la.alert_uid).where(la.id == latest_id,
                                                                                  la.coverage.is_not(None)).subquery()
    return {int(c): n for c, n in session.execute(select(base.c.coverage, func.count()).group_by(base.c.coverage))}


def case_dispositions(session) -> dict[str, int]:
    return {d or "none": c for d, c in session.execute(select(Case.disposition, func.count()).group_by(Case.disposition))}


@dataclass(frozen=True)
class DecisionTimes:
    count: int
    median_minutes: float | None
    p90_minutes: float | None
    by_priority: dict[str, tuple[int, float]]


def decision_times(session) -> DecisionTimes:
    """Minutes from case creation to its first resolution, from case_transitions (real decisions only)."""
    first = (select(CaseTransition.case_id, func.min(CaseTransition.created_at).label("at"))
             .where(CaseTransition.to_status == "resolved").group_by(CaseTransition.case_id).subquery())
    rows = session.execute(select(Case.priority, Case.created_at, first.c.at).join(first, first.c.case_id == Case.id)).all()
    minutes, by_prio = [], defaultdict(list)
    for prio, created, resolved in rows:
        value = (_dt(resolved) - _dt(created)).total_seconds() / 60
        minutes.append(value)
        by_prio[prio].append(value)
    if not minutes:
        return DecisionTimes(0, None, None, {})
    ordered = sorted(minutes)
    p90 = ordered[min(len(ordered) - 1, int(round(0.9 * (len(ordered) - 1))))]
    return DecisionTimes(len(minutes), statistics.median(minutes), p90,
                         {p: (len(v), statistics.median(v)) for p, v in sorted(by_prio.items())})


def analyst_workload(session) -> list[tuple[str, int, int, int]]:
    """(analyst, active cases assigned, transitions made, tasks completed)."""
    assigned = dict(session.execute(select(User.username, func.count(Case.id)).join(Case, Case.assignee_id == User.id)
                                    .where(Case.status.in_(sorted(ACTIVE))).group_by(User.username)).all())
    transitions = Counter(dict(session.execute(select(CaseTransition.actor, func.count()).where(
        CaseTransition.actor.like("user:%")).group_by(CaseTransition.actor)).all()))
    completed = Counter(dict(session.execute(select(CaseTask.completed_by, func.count()).where(
        CaseTask.completed_by.like("user:%")).group_by(CaseTask.completed_by)).all()))
    names = set(assigned) | {a.removeprefix("user:") for a in transitions} | {a.removeprefix("user:") for a in completed}
    return sorted(((n, assigned.get(n, 0), transitions.get(f"user:{n}", 0), completed.get(f"user:{n}", 0)) for n in names),
                  key=lambda r: (-r[1], r[0]))


def since_days(now: datetime, days: int | None) -> datetime | None:
    return None if days is None else now - timedelta(days=days)
