"""Case evidence, timeline and entities (task 22.1; Requirements 13.1-13.4).

* Evidence rows are append-only. Each stores ``content_sha256`` = SHA-256 of the
  canonical ``{type, ref, content}``; ``verify_case_evidence`` recomputes it.
* Alert evidence stores a *reference* to the immutable alert plus the SHA-256 of
  its raw record; verification re-derives the reference from the current alert,
  so a changed raw record or a changed referenced field is reported.
* File and external references record what the analyst supplied (URI and, if
  given, the analyst's hash); SOCmation does not fetch or read the target.
* The timeline is a chronological read view over the append-only case history
  (transitions, events, evidence). Entities are derived from attached alerts and
  their stored enrichments; nothing is inferred.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select

from socmation.persistence.models import (
    Alert,
    AlertEnrichment,
    CaseAlert,
    CaseEvent,
    CaseEvidence,
    CaseTransition,
)

ANALYST_EVIDENCE_TYPES = ("note", "file_reference", "external_reference")


def canonical_content(evidence_type: str, content_ref: str, content: dict[str, Any]) -> bytes:
    return json.dumps(
        {"type": evidence_type, "ref": content_ref, "content": content}, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str,
    ).encode("utf-8")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def add_evidence(
    session, case_id: int, evidence_type: str, content_ref: str, content: dict[str, Any], *, source: str,
    created_by: str, at: datetime,
) -> CaseEvidence:
    body = json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
    row = CaseEvidence(
        case_id=case_id, evidence_type=evidence_type, source=source, content_ref=content_ref, content_json=body,
        content_sha256=hashlib.sha256(canonical_content(evidence_type, content_ref, json.loads(body))).hexdigest(),
        created_by=created_by, created_at=at,
    )
    session.add(row)
    session.flush()
    return row


def alert_reference(alert: Alert) -> dict[str, Any]:
    """The immutable facts of an alert recorded as evidence; re-derived during verification."""
    return {
        "alert_uid": alert.alert_uid,
        "source_system": alert.source_system,
        "source_index": alert.source_index,
        "source_doc_id": alert.source_doc_id,
        "raw_format": alert.raw_format,
        "raw_record_sha256": sha256_text(alert.raw_record),
        "rule_id": alert.rule_id,
        "rule_description": alert.rule_description,
        "event_timestamp": alert.event_timestamp.isoformat() if alert.event_timestamp else None,
    }


def alert_evidence(session, case_id: int, alert: Alert, *, created_by: str, at: datetime) -> CaseEvidence:
    return add_evidence(session, case_id, "alert", f"alert:{alert.alert_uid}", alert_reference(alert), source="system",
                        created_by=created_by, at=at)


@dataclass(frozen=True)
class EvidenceCheck:
    evidence_id: int
    valid: bool
    problem: str | None = None


def verify_case_evidence(session, case_id: int) -> list[EvidenceCheck]:
    rows = session.execute(select(CaseEvidence).where(CaseEvidence.case_id == case_id).order_by(CaseEvidence.id)).scalars()
    checks = []
    for row in rows:
        content = json.loads(row.content_json)
        expected = hashlib.sha256(canonical_content(row.evidence_type, row.content_ref, content)).hexdigest()
        if expected != row.content_sha256:
            checks.append(EvidenceCheck(row.id, False, "content does not match its recorded hash"))
            continue
        if row.evidence_type == "alert":
            alert = session.get(Alert, content["alert_uid"])
            if alert is None:
                checks.append(EvidenceCheck(row.id, False, "referenced alert is missing"))
                continue
            if sha256_text(alert.raw_record) != content["raw_record_sha256"]:
                checks.append(EvidenceCheck(row.id, False, "alert raw record differs from the recorded hash"))
                continue
            changed = sorted(k for k, v in alert_reference(alert).items() if content.get(k) != v)
            if changed:
                checks.append(EvidenceCheck(row.id, False, f"alert fields differ from the evidence record: {changed}"))
                continue
        checks.append(EvidenceCheck(row.id, True))
    return checks


def enrichment_snapshot(session, case_id: int) -> dict[str, dict[str, str]]:
    """Stored enrichment values of the case's alerts, keyed by alert uid. Empty when none exist."""
    rows = session.execute(
        select(AlertEnrichment)
        .join(CaseAlert, CaseAlert.alert_uid == AlertEnrichment.alert_uid)
        .where(CaseAlert.case_id == case_id)
        .order_by(AlertEnrichment.alert_uid, AlertEnrichment.id)
    ).scalars()
    snapshot: dict[str, dict[str, str]] = {}
    for row in rows:
        snapshot.setdefault(row.alert_uid, {})[f"{row.source}.{row.attribute}"] = row.value
    return snapshot


def case_entities(session, case_id: int) -> dict[str, list[str]]:
    """Affected hosts, addresses, users and alert references of a case, from its attached alerts (Req 13.3)."""
    alerts = session.execute(
        select(Alert).join(CaseAlert, CaseAlert.alert_uid == Alert.alert_uid).where(CaseAlert.case_id == case_id)
    ).scalars().all()
    hosts, addresses, users, rule_groups = set(), set(), set(), set()
    for alert in alerts:
        for value in (alert.agent_id, alert.agent_name, alert.agent_ip):
            if value:
                hosts.add(value)
        for value in (alert.src_ip, alert.dst_ip):
            if value:
                addresses.add(value)
        for value in (alert.src_user, alert.dst_user):
            if value:
                users.add(value)
        if alert.rule_groups_json:
            try:
                rule_groups.update(g for g in json.loads(alert.rule_groups_json) if isinstance(g, str))
            except json.JSONDecodeError:
                pass
    return {
        "alerts": sorted(a.alert_uid for a in alerts),
        "hosts": sorted(hosts),
        "addresses": sorted(addresses),
        "users": sorted(users),
        "rule_groups": sorted(rule_groups),
        "source_addresses": sorted({a.src_ip for a in alerts if a.src_ip}),
    }


_KIND_ORDER = {"transition": 0, "event": 1, "evidence": 2}


def case_timeline(session, case_id: int) -> list[dict[str, Any]]:
    """Chronological case history (Requirement 13.4): ordered by time, then kind, then id."""
    items: list[dict[str, Any]] = []
    for t in session.execute(select(CaseTransition).where(CaseTransition.case_id == case_id)).scalars():
        items.append({"at": t.created_at, "kind": "transition", "id": t.id, "actor": t.actor,
                      "summary": f"{t.from_status or 'created'} -> {t.to_status}", "detail": {"reason": t.reason}})
    for e in session.execute(select(CaseEvent).where(CaseEvent.case_id == case_id)).scalars():
        items.append({"at": e.created_at, "kind": "event", "id": e.id, "actor": e.actor, "summary": e.event_type,
                      "detail": json.loads(e.detail_json)})
    for v in session.execute(select(CaseEvidence).where(CaseEvidence.case_id == case_id)).scalars():
        items.append({"at": v.created_at, "kind": "evidence", "id": v.id, "actor": v.created_by,
                      "summary": f"evidence {v.evidence_type}: {v.content_ref}", "detail": {"sha256": v.content_sha256}})
    items.sort(key=lambda item: (item["at"], _KIND_ORDER[item["kind"]], item["id"]))
    return items
