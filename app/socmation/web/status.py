"""Data for the operations status page: connector health and historical imports. Read-only, no secrets."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from socmation.config.settings import Settings
from socmation.connectors.state import StatusView, get_state, historical_imports, status_view
from socmation.persistence.database import Database


@dataclass(frozen=True)
class ImportRow:
    run_id: int
    kind: str
    source: str
    status: str
    accepted: int
    replayed: int
    rejected: int
    started_at: datetime


def load_status(database: Database, settings: Settings, now: datetime) -> tuple[list[StatusView], list[ImportRow]]:
    with database.read() as session:
        views = [status_view(get_state(session, p.id), p, now) for p in settings.connectors]
        imports = [
            ImportRow(r.id, "CSV" if r.source_system == "csv" else "Wazuh file", r.source_name, r.status,
                      r.rows_accepted, r.rows_replayed, r.rows_rejected, r.started_at)
            for r in historical_imports(session)
        ]
    return views, imports


def badge(view: StatusView) -> str:
    """Only ``current`` is live; everything else says why it is not."""
    if view.live:
        return "LIVE"
    return {
        "delayed": "CONNECTED - DELAYED (not live)", "no_data": "CONNECTED - NO ALERTS YET",
        "connecting": "CONNECTING", "pending_first_sync": "NOT SYNCHRONIZED YET",
        "disabled": "DISABLED", "not_configured": "NOT CONFIGURED",
    }.get(view.status, view.status.upper().replace("_", " "))
