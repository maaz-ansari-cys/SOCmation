"""Case export (task 35.1; Requirements 21.1, 21.2).

``export_case`` produces a JSON report (case details, disposition, attached
alerts, timeline, tasks, evidence with integrity results) and a CSV of the
attached alerts. It requires the ``case.view`` permission and appends a
``case.export`` audit event in the same transaction that reads the data.

CSV values that a spreadsheet would treat as a formula (leading ``=``, ``+``,
``-``, ``@``, tab or carriage return, also after leading whitespace) are
prefixed with a single quote (``neutralize``). JSON is not interpreted by
spreadsheets and is left as is.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from datetime import datetime

from socmation.audit.writer import AuditWriter
from socmation.auth.principal import AuthorizationError, Principal
from socmation.cases.service import CaseError
from socmation.persistence.database import Database
from socmation.web import queries

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
CSV_COLUMNS = ("alert_uid", "event_time", "priority", "priority_points", "rule_id", "rule_level", "description", "agent",
               "src_ip", "scoring_status", "in_distribution", "primary_probability", "duplicate_of", "group_id")


def neutralize(value: object) -> str:
    """Text for a CSV cell that no spreadsheet evaluates as a formula (Requirement 21.2)."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \u00a0")
    if text.startswith(FORMULA_PREFIXES) or stripped.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


def csv_text(rows: list[list[object]], header: tuple[str, ...]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow([neutralize(h) for h in header])
    for row in rows:
        writer.writerow([neutralize(v) for v in row])
    return buffer.getvalue()


@dataclass(frozen=True)
class CaseExport:
    case_id: int
    json_bytes: bytes
    csv_bytes: bytes
    file_stem: str


def _iso(value):
    return value.isoformat() if isinstance(value, datetime) else value


def export_case(database: Database, principal: Principal, case_id: int, *, now: datetime) -> CaseExport:
    principal.require("case.view")
    with database.write() as session:
        detail = queries.case_detail(session, case_id)
        if detail is None:
            raise CaseError("unknown_case", f"case {case_id} does not exist")
        c = detail.case
        report = {
            "export": {"generated_at": now.isoformat(), "generated_by": principal.audit_name, "format": "socmation-case/1"},
            "case": {
                "id": c.id, "title": c.title, "status": c.status, "priority": c.priority, "disposition": c.disposition,
                "summary": c.summary, "escalation_target": c.escalation_target, "origin": c.origin,
                "correlation_key": c.correlation_key, "assignee": detail.assignee.username if detail.assignee else None,
                "previous_case_id": c.previous_case_id, "merged_into_case_id": c.merged_into_case_id,
                "alert_count": c.alert_count, "created_by": c.created_by, "created_at": _iso(c.created_at),
                "updated_at": _iso(c.updated_at), "version": c.version,
            },
            "alerts": [{
                "alert_uid": a.alert_uid, "event_time": _iso(a.time), "priority": a.priority, "priority_points": a.points,
                "rule_id": a.rule_id, "rule_level": a.rule_level, "description": a.description, "agent": a.agent,
                "src_ip": a.src_ip, "scoring_status": a.scoring_status, "in_distribution": a.in_distribution,
                "primary_probability": a.probability, "duplicate_of": a.duplicate_of, "group_id": a.group_id,
            } for a in detail.alerts],
            "timeline": [{**item, "at": _iso(item["at"])} for item in detail.timeline],
            "tasks": [{
                "id": t.id, "title": t.title, "required": t.required, "status": t.status, "origin": t.origin,
                "completed_by": t.completed_by, "completed_at": _iso(t.completed_at), "cancel_reason": t.cancel_reason,
            } for t in detail.tasks],
            "evidence": [{
                "id": e.id, "type": e.evidence_type, "source": e.source, "reference": e.content_ref,
                "content": json.loads(e.content_json), "sha256": e.content_sha256, "created_by": e.created_by,
                "created_at": _iso(e.created_at), "integrity_valid": detail.evidence_checks.get(e.id, (None, None))[0],
                "integrity_problem": detail.evidence_checks.get(e.id, (None, None))[1],
            } for e in detail.evidence],
            "approvals": [{
                "id": r.id, "action": r.action_name, "status": r.status, "requested_by": r.requested_by,
                "justification": r.justification, "decided_at": _iso(r.decided_at), "decision_comment": r.decision_comment,
                "manual_task_id": r.manual_task_id, "note": "SOCmation never performs restricted actions itself",
            } for r in detail.approvals],
            "model_notice": "Model outputs are dataset-informed classifications, not verified maliciousness.",
        }
        rows = [[a[k] for k in CSV_COLUMNS] for a in report["alerts"]]
        AuditWriter(session).append(
            actor=principal.audit_name, actor_role=principal.role, action="case.export", target_type="case",
            target_id=c.id, detail={"alerts": len(rows), "formats": ["json", "csv"]}, at=now,
        )
    return CaseExport(
        case_id=case_id,
        json_bytes=json.dumps(report, indent=2, ensure_ascii=False, default=str).encode("utf-8"),
        csv_bytes=csv_text(rows, CSV_COLUMNS).encode("utf-8"),
        file_stem=f"socmation-case-{case_id}-{now:%Y%m%dT%H%M%SZ}",
    )


__all__ = ["AuthorizationError", "CaseExport", "export_case", "neutralize", "csv_text"]
