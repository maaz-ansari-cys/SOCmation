"""Helpers for M3 tests: Wazuh-style alerts inserted directly through the repository."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from socmation.ingestion.records import RAW_FORMAT_JSON, NormalizedAlert, NormalizedRecord
from socmation.persistence.repositories import AlertRepository

T0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)  # aligned to 300 s and 3600 s windows
INGESTED = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)

BASE = {
    "rule_id": "5710",
    "rule_level": 5,
    "rule_description": "sshd: Attempt to login using a non-existent user",
    "rule_groups_json": '["syslog", "sshd", "authentication_failed"]',
    "decoder": "sshd",
    "agent_id": "001",
    "agent_name": "web-01",
    "agent_ip": "10.0.0.5",
    "src_ip": "203.0.113.9",
    "location": "/var/log/auth.log",
}


def wazuh_alert(doc_id: str, *, seconds: float | None = 0, index: str = "wazuh-alerts-4.x-2026.12.11", **fields) -> NormalizedRecord:
    values = dict(BASE)
    values.update(fields)
    event_time = None if seconds is None else T0 + timedelta(seconds=seconds)
    document = {"id": doc_id, "timestamp": event_time.isoformat() if event_time else None, **values}
    alert = NormalizedAlert(
        source_system="wazuh",
        source_index=index,
        source_doc_id=doc_id,
        raw_record=json.dumps(document, sort_keys=True),
        raw_format=RAW_FORMAT_JSON,
        mapping_version="test",
        wazuh_alert_id=doc_id,
        event_timestamp=event_time,
        **values,
    )
    return NormalizedRecord(alert)


def insert(db, *records: NormalizedRecord, ingested_at: datetime = INGESTED) -> dict[str, str]:
    with db.write() as session:
        uids = AlertRepository(session).add_many(list(records), ingested_at=ingested_at, ingestion_run_id=None)
    return {r.alert.source_doc_id: uid for r, uid in zip(records, uids)}
