"""Helpers for M1 tests: temporary migrated databases and controlled CSV fixtures."""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
from pathlib import Path

from socmation.persistence.database import Database
from socmation.persistence.migrate import upgrade

FEATURES = ("rule_level", "rule_id", "rule_groups", "decoder", "event_name", "protocol")
LABELS = ("scenario", "duplicate_group_id", "original_label", "target")

ROW_A = {
    "rule_level": "5",
    "rule_id": "31101",
    "rule_groups": '["web", "accesslog", "attack"]',
    "decoder": "web-accesslog",
    "event_name": "Web server 400 error code.",
    "protocol": "GET",
}
ROW_B = {
    "rule_level": "3",
    "rule_id": "52507",
    "rule_groups": '["clamd", "freshclam", "virus"]',
    "decoder": "freshclam",
    "event_name": "ClamAV database update",
    "protocol": "",
}

WAZUH_ALERT = {
    "timestamp": "2026-12-10T10:15:30.123+0000",
    "rule": {
        "level": 5,
        "description": "Web server 400 error code.",
        "id": "31101",
        "mitre": {"id": ["T1190"]},
        "groups": ["web", "accesslog", "attack"],
    },
    "agent": {"id": "001", "name": "web-01", "ip": "10.0.0.5"},
    "manager": {"name": "wazuh-manager"},
    "id": "1702203330.123456",
    "full_log": '203.0.113.9 - - [10/Dec/2026:10:15:30 +0000] "GET /admin HTTP/1.1" 400 512',
    "decoder": {"name": "web-accesslog"},
    "data": {"protocol": "GET", "srcip": "203.0.113.9", "url": "/admin", "id": "400"},
    "location": "/var/log/nginx/access.log",
}


def make_database(path: Path) -> Database:
    database = Database(path)
    upgrade(database.engine)
    return database


def row_text(values: list[str] | tuple[str, ...]) -> str:
    """Exact CSV text csv.writer produces for one row, without its terminator."""
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerow(values)
    return buffer.getvalue()[:-1]


def build_csv(header: list[str], rows: list[list[str]], *, terminator: str = "\r\n", final_terminator: bool = True) -> str:
    lines = [row_text(header)] + [row_text(r) for r in rows]
    text = terminator.join(lines)
    return text + terminator if final_terminator else text


def rows_from_dicts(header: list[str], dicts: list[dict]) -> list[list[str]]:
    return [[d.get(column, "") for column in header] for d in dicts]


def write_text(path: Path, text: str, *, gz: bool = False, bom: bool = False) -> Path:
    data = (b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8")
    if gz:
        with gzip.open(path, "wb") as handle:
            handle.write(data)
    else:
        path.write_bytes(data)
    return path


def content_sha256(text: str, *, bom: bool = False) -> str:
    return hashlib.sha256((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8")).hexdigest()


def wazuh_text(document: dict | None = None, **dumps_kwargs) -> str:
    return json.dumps(WAZUH_ALERT if document is None else document, **dumps_kwargs)
