"""Audit writer (Requirements 19.1-19.3, task 17.1).

Each event's ``entry_hash`` is the SHA-256 of its canonical content including
``prev_hash`` (the previous event's ``entry_hash``; 64 zeros for the first).
Altering, removing or reordering any event therefore breaks verification from
that point on. Events are numbered consecutively inside the caller's write
transaction, which holds the database write lock, so the chain cannot fork.
Database triggers (migration 0005) refuse UPDATE and DELETE of audit events.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import String, select, type_coerce
from sqlalchemy.orm import Session

from socmation.persistence.models import AuditEvent
from socmation.persistence.types import UtcDateTime

GENESIS_HASH = "0" * 64
ACTOR_ROLES = ("system", "l1", "lead", "admin", "anonymous")


def canonical_payload(
    *, id: int, created_at: str, actor: str, actor_role: str, action: str, target_type: str,
    target_id: str | None, outcome: str, detail_json: str, prev_hash: str,
) -> bytes:
    payload = {
        "id": id, "created_at": created_at, "actor": actor, "actor_role": actor_role, "action": action,
        "target_type": target_type, "target_id": target_id, "outcome": outcome, "detail": detail_json,
        "prev_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash_for(**fields: Any) -> str:
    return hashlib.sha256(canonical_payload(**fields)).hexdigest()


def _stored_time(value: datetime) -> str:
    return UtcDateTime().process_bind_param(value, None)


@dataclass(frozen=True)
class ChainVerification:
    valid: bool
    checked: int
    first_invalid_id: int | None = None
    problem: str | None = None


def verify_events(events: Iterable[dict[str, Any]]) -> ChainVerification:
    """Verify a chain given as dicts with the stored column values (``created_at`` as stored text)."""
    previous, expected_id, checked = GENESIS_HASH, 1, 0
    for event in events:
        if event["id"] != expected_id:
            return ChainVerification(False, checked, event["id"], f"expected event id {expected_id}")
        if event["prev_hash"] != previous:
            return ChainVerification(False, checked, event["id"], "prev_hash does not match the previous event")
        recomputed = entry_hash_for(
            id=event["id"], created_at=event["created_at"], actor=event["actor"], actor_role=event["actor_role"],
            action=event["action"], target_type=event["target_type"], target_id=event["target_id"],
            outcome=event["outcome"], detail_json=event["detail_json"], prev_hash=event["prev_hash"],
        )
        if recomputed != event["entry_hash"]:
            return ChainVerification(False, checked, event["id"], "entry_hash does not match the event content")
        previous, expected_id, checked = event["entry_hash"], expected_id + 1, checked + 1
    return ChainVerification(True, checked)


class AuditWriter:
    """Appends audit events inside the caller's write transaction."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def append(
        self,
        *,
        actor: str,
        actor_role: str,
        action: str,
        target_type: str,
        target_id: str | int | None,
        outcome: str = "success",
        detail: dict[str, Any] | None = None,
        at: datetime,
    ) -> AuditEvent:
        if actor_role not in ACTOR_ROLES:
            raise ValueError(f"unknown actor role {actor_role!r}")
        last = self.session.execute(
            select(AuditEvent.id, AuditEvent.entry_hash).order_by(AuditEvent.id.desc()).limit(1)
        ).first()
        next_id = (last[0] + 1) if last else 1
        prev_hash = last[1] if last else GENESIS_HASH
        detail_json = json.dumps(detail or {}, sort_keys=True, ensure_ascii=False, default=str)
        target = None if target_id is None else str(target_id)
        created = _stored_time(at)
        event = AuditEvent(
            id=next_id, created_at=at, actor=actor, actor_role=actor_role, action=action, target_type=target_type,
            target_id=target, outcome=outcome, detail_json=detail_json, prev_hash=prev_hash,
            entry_hash=entry_hash_for(
                id=next_id, created_at=created, actor=actor, actor_role=actor_role, action=action,
                target_type=target_type, target_id=target, outcome=outcome, detail_json=detail_json, prev_hash=prev_hash,
            ),
        )
        self.session.add(event)
        self.session.flush()
        return event


def stored_events(session: Session) -> list[dict[str, Any]]:
    """Read the chain as stored (raw text timestamps), ordered by id."""
    rows = session.execute(
        select(
            AuditEvent.id, type_coerce(AuditEvent.created_at, String()).label("created_at"), AuditEvent.actor,
            AuditEvent.actor_role, AuditEvent.action, AuditEvent.target_type, AuditEvent.target_id, AuditEvent.outcome,
            AuditEvent.detail_json, AuditEvent.prev_hash, AuditEvent.entry_hash,
        ).order_by(AuditEvent.id)
    ).mappings().all()
    return [dict(row) for row in rows]


def verify_chain(session: Session) -> ChainVerification:
    return verify_events(stored_events(session))
