"""Fingerprint-based duplicate detection primitives (Requirement 7.2, task 14.1).

This is separate from **replay detection**, which is enforced at ingestion by
the unique ``(source_index, source_doc_id)`` constraint (Requirement 7.1): a
replayed record never becomes a second alert, so it never reaches this module.

Fingerprint fields (Requirement 7.2): rule identifier, agent identifier, source
address, destination address, user (source and destination user) and location.

Eligibility: an alert is fingerprinted only when it has a ``rule_id`` **and** at
least one entity field (agent, source/destination address or user). Without an
entity the fingerprint would reduce to the rule alone and would wrongly mark
distinct events (for example every CSV row of one rule) as duplicates.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

FINGERPRINT_FIELDS: tuple[str, ...] = ("rule_id", "agent_id", "src_ip", "dst_ip", "src_user", "dst_user", "location")
ENTITY_FIELDS: tuple[str, ...] = ("agent_id", "src_ip", "dst_ip", "src_user", "dst_user")

ORIGINAL = "original"
DUPLICATE = "duplicate"
INELIGIBLE = "ineligible"


@dataclass(frozen=True)
class FingerprintResult:
    eligible: bool
    fingerprint: str | None
    reason: str


def _value(alert: Any, name: str) -> Any:
    return alert.get(name) if isinstance(alert, dict) else getattr(alert, name)


def fingerprint_of(values: dict[str, Any]) -> str:
    """Deterministic SHA-256 over the fingerprint fields (missing values as null)."""
    payload = [values.get(name) for name in FINGERPRINT_FIELDS]
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode("utf-8")).hexdigest()


def fingerprint(alert: Any) -> FingerprintResult:
    values = {name: _value(alert, name) for name in FINGERPRINT_FIELDS}
    if values["rule_id"] is None:
        return FingerprintResult(False, None, "no rule_id; duplicate detection not applicable")
    if all(values[name] is None for name in ENTITY_FIELDS):
        return FingerprintResult(
            False, None, "no agent, address or user fields; the rule alone cannot identify a duplicate"
        )
    return FingerprintResult(True, fingerprint_of(values), "fingerprint over rule, entity and location fields")


def window_start(moment: datetime, window_seconds: int) -> datetime:
    """Start of the fixed, epoch-aligned window containing ``moment``."""
    if moment.tzinfo is None:
        raise ValueError("window_start requires a timezone-aware datetime")
    seconds = int(moment.timestamp() // window_seconds) * window_seconds
    return datetime.fromtimestamp(seconds, tz=timezone.utc)
