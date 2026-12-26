"""Connector state: lease, cursor and health, and the status shown to operators (M6).

Stored statuses (``connector_state.status``):

* ``pending_first_sync``: configured, never attempted.
* ``connecting``: a synchronization run holds the lease right now.
* ``current``: the last run succeeded and the newest alert is within ``freshness_seconds``.
* ``delayed``: the last run succeeded but the newest alert is older than that.
* ``no_data``: the last run succeeded but no alert has been retrieved yet.
* ``disconnected``: unreachable, timed out, refused, server error or incomplete results.
* ``auth_failed``: HTTP 401 (bad credentials) or 403 (missing read permission).
* ``tls_error``: certificate verification or handshake failed.
* ``config_error``: missing secret, invalid CA file, wrong endpoint type, rejected query.
* ``error``: an internal error (database or defect); see the worker log.

``effective_status`` adds what only time reveals: a ``connecting`` row whose
lease expired (the run died) and a successful state that has not been renewed
for several poll intervals are reported as ``disconnected``, and freshness is
recomputed at read time, so a stale success is never shown as ``current``.
Only ``current`` means live telemetry; ``disabled`` and ``not_configured`` come
from the configuration, and file imports are always ``historical``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, update

from socmation.config.settings import WazuhProfile
from socmation.persistence.models import ConnectorState, IngestionRun

SUCCESS_STATUSES = ("current", "delayed", "no_data")


def human_age(seconds: float) -> str:
    seconds = int(abs(seconds))
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60}m"
    if seconds < 172_800:
        return f"{seconds // 3600}h"
    return f"{seconds // 86_400}d"


def freshness(newest_ms: int | None, now: datetime, limit_seconds: int) -> tuple[str, str]:
    if newest_ms is None:
        return "no_data", "connected; no alerts retrieved yet"
    age = now.timestamp() - newest_ms / 1000
    if age < -60:
        return "current", f"connected; newest alert is {human_age(age)} in the future (check the clocks of both hosts)"
    if age <= limit_seconds:
        return "current", f"connected; newest alert {human_age(age)} old"
    return "delayed", f"connected; newest alert is {human_age(age)} old (freshness limit {human_age(limit_seconds)})"


def get_state(session, profile_id: str) -> ConnectorState | None:
    return session.get(ConnectorState, profile_id)


def ensure_state(session, profile_id: str, *, now: datetime) -> ConnectorState:
    state = session.get(ConnectorState, profile_id)
    if state is None:
        state = ConnectorState(
            profile_id=profile_id, integration_type="wazuh", status="pending_first_sync", tls_insecure=False,
            consecutive_failures=0, alerts_ingested=0, updated_at=now,
        )
        session.add(state)
        session.flush()
    return state


def acquire_lease(session, profile_id: str, owner: str, *, now: datetime, lease_seconds: int) -> bool:
    """Take the profile's lease in the caller's write transaction (BEGIN IMMEDIATE serializes this)."""
    state = ensure_state(session, profile_id, now=now)
    if state.lease_owner is not None and state.lease_owner != owner and state.lease_expires_at > now:
        return False
    state.lease_owner, state.lease_expires_at = owner, now + timedelta(seconds=lease_seconds)
    state.status, state.last_attempt_at, state.updated_at = "connecting", now, now
    return True


def cursor_of(state: ConnectorState) -> list | None:
    return json.loads(state.cursor_sort_json) if state.cursor_sort_json else None


@dataclass(frozen=True)
class StatusView:
    profile_id: str
    name: str
    status: str
    detail: str | None
    live: bool
    endpoint: str | None
    tls_insecure: bool
    last_success_at: datetime | None
    last_attempt_at: datetime | None
    last_error: str | None
    consecutive_failures: int
    next_attempt_at: datetime | None
    newest_alert_at: datetime | None
    cursor: str | None
    alerts_ingested: int
    manager_status: str | None
    manager_detail: str | None
    agents_known: int | None


def effective_status(state: ConnectorState | None, profile: WazuhProfile, now: datetime) -> tuple[str, str | None]:
    if not profile.enabled:
        return "disabled", "profile is disabled in the configuration"
    if profile.indexer is None:
        return "not_configured", "no Indexer endpoint configured"
    if state is None:
        return "pending_first_sync", "configured; no synchronization attempted yet"
    if state.status == "connecting":
        if state.lease_expires_at is None or state.lease_expires_at <= now:
            return "disconnected", "a synchronization run stopped without finishing (worker interrupted)"
        return "connecting", state.status_detail
    if state.status in SUCCESS_STATUSES:
        stale_after = max(3 * profile.poll_interval_seconds, profile.poll_interval_seconds + 120)
        if state.last_success_at is None or (now - state.last_success_at).total_seconds() > stale_after:
            since = human_age((now - state.last_success_at).total_seconds()) if state.last_success_at else "ever"
            return "disconnected", f"no successful synchronization for {since}; the worker may be stopped"
        return freshness(state.cursor_event_ms, now, profile.indexer.freshness_seconds)
    return state.status, state.status_detail


def status_view(state: ConnectorState | None, profile: WazuhProfile, now: datetime) -> StatusView:
    status, detail = effective_status(state, profile, now)
    newest = None
    if state is not None and state.cursor_event_ms is not None:
        from datetime import timezone

        newest = datetime.fromtimestamp(state.cursor_event_ms / 1000, tz=timezone.utc)
    return StatusView(
        profile_id=profile.id, name=profile.name, status=status, detail=detail, live=status == "current",
        endpoint=state.endpoint if state else None, tls_insecure=bool(state.tls_insecure) if state else False,
        last_success_at=state.last_success_at if state else None,
        last_attempt_at=state.last_attempt_at if state else None,
        last_error=state.last_error if state else None,
        consecutive_failures=state.consecutive_failures if state else 0,
        next_attempt_at=state.next_attempt_at if state else None, newest_alert_at=newest,
        cursor=f"{state.cursor_index}/{state.cursor_doc_id}" if state and state.cursor_doc_id else None,
        alerts_ingested=state.alerts_ingested if state else 0,
        manager_status=state.manager_status if state else None, manager_detail=state.manager_detail if state else None,
        agents_known=state.agents_known if state else None,
    )


def historical_imports(session, limit: int = 20) -> list[IngestionRun]:
    """File-based imports (CSV, JSON, JSONL): always historical data, never live telemetry."""
    return list(session.execute(
        select(IngestionRun).where(IngestionRun.source_system.in_(["csv", "wazuh_file"]))
        .order_by(IngestionRun.id.desc()).limit(limit)
    ).scalars())


def release_lease(session, profile_id: str, owner: str) -> None:
    session.execute(
        update(ConnectorState).where(ConnectorState.profile_id == profile_id, ConnectorState.lease_owner == owner)
        .values(lease_owner=None, lease_expires_at=None)
    )
