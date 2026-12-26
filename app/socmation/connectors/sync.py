"""Incremental Indexer synchronization for one profile (task 27.1; Requirements 5.2-5.5, 6.x).

One run:

1. Takes the profile lease (``connector_state``) in a write transaction. If
   another live run holds it, this run does nothing (no overlapping syncs).
2. Queries ``time_field >= cursor - overlap`` (first run: ``now -
   initial_lookback_hours``), sorted by (time, tiebreaker) and paged with
   ``search_after``; at most ``max_pages_per_cycle`` pages per run.
3. Commits each page in **one** write transaction: new alerts (normalized by the
   M1 Wazuh mapping, raw ``_source`` kept), replays skipped by the
   ``(source_index, source_doc_id)`` identity (``_index``, ``_id``), rejections
   for hits without a usable ``_source``, run counters, and the cursor. The
   cursor only moves forward, and only in the transaction that commits the page
   it points into (5.3); a failed or interrupted page leaves it unchanged.
4. On success records the freshness status; on failure keeps the cursor,
   records the sanitized error and status, and schedules the next attempt with
   exponential back-off bounded by ``backoff_max_seconds`` (5.5).

The connector never scores, deduplicates, correlates, creates cases or runs
workflows; the existing services do that afterwards on the stored alerts.

Why overlap plus identity: events with equal timestamps are ordered by the
tiebreaker, so ``search_after`` never skips one inside a run. Between runs the
query restarts ``overlap_seconds`` before the cursor, so an alert indexed late
(with an earlier timestamp than alerts already seen) is still found if it is at
most ``overlap_seconds`` late; the overlap's already-stored alerts are replays.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, update

from socmation.config.secrets import RedactionRegistry, SecretResolver
from socmation.config.settings import WazuhProfile
from socmation.connectors.http import BAD_RESPONSE, ConnectorError, endpoint_label, resolve_password, sanitize
from socmation.connectors.indexer import Hit, IndexerClient
from socmation.connectors.state import (
    acquire_lease,
    cursor_of,
    ensure_state,
    freshness,
    release_lease,
)
from socmation.ingestion.normalizer import WAZUH_MAPPING_VERSION, normalize_wazuh
from socmation.ingestion.records import RAW_FORMAT_JSON, NormalizedRecord, RawRecord
from socmation.ingestion.store import store_new_alerts
from socmation.persistence.database import Database
from socmation.persistence.models import ConnectorRejection, ConnectorState
from socmation.persistence.repositories import IngestionRunRepository
from socmation.persistence.types import utc_now

logger = logging.getLogger(__name__)

SOURCE_SYSTEM_WAZUH = "wazuh"
RUN_SOURCE_SYSTEM = "wazuh_indexer"


def default_owner() -> str:
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


@dataclass
class SyncResult:
    profile_id: str
    outcome: str  # synced | failed | skipped_lease | disabled | not_configured
    status: str
    detail: str | None = None
    pages: int = 0
    hits: int = 0
    accepted: int = 0
    replayed: int = 0
    rejected: int = 0
    backlog: bool = False
    run_id: int | None = None


@dataclass(frozen=True)
class _Rejected:
    index: str
    doc_id: str
    raw: str
    reason: str


def hit_to_record(hit: Hit) -> NormalizedRecord | _Rejected:
    if not isinstance(hit.index, str) or not hit.index or not isinstance(hit.doc_id, str) or not hit.doc_id:
        raise ConnectorError(BAD_RESPONSE, "a search hit has no _index or _id; the response cannot be used")
    if not isinstance(hit.source, dict):
        raw = json.dumps({"_index": hit.index, "_id": hit.doc_id, "_source": hit.source}, default=str)
        return _Rejected(hit.index, hit.doc_id, raw, "document has no _source object")
    raw = json.dumps(hit.source, ensure_ascii=False, separators=(",", ":"))
    return NormalizedRecord(alert=normalize_wazuh(RawRecord(SOURCE_SYSTEM_WAZUH, hit.index, hit.doc_id, raw, RAW_FORMAT_JSON)))


def _sort_key(values: list) -> tuple:
    return tuple(values)


class IndexerSync:
    def __init__(
        self,
        database: Database,
        profile: WazuhProfile,
        *,
        secrets: SecretResolver,
        registry: RedactionRegistry,
        clock: Callable[[], datetime] = utc_now,
        transport=None,
        owner: str | None = None,
        lease_seconds: int = 300,
        stale_run_after: timedelta = timedelta(seconds=300),
    ) -> None:
        self.database = database
        self.profile = profile
        self.secrets = secrets
        self.registry = registry
        self.clock = clock
        self.transport = transport
        self.owner = owner or default_owner()
        self.lease_seconds = lease_seconds
        self.stale_run_after = stale_run_after

    def is_due(self) -> bool:
        with self.database.read() as session:
            state = session.get(ConnectorState, self.profile.id)
            return state is None or state.next_attempt_at is None or state.next_attempt_at <= self.clock()

    # ------------------------------------------------------------------ one run

    def run(self) -> SyncResult:
        profile = self.profile
        if not profile.enabled:
            return SyncResult(profile.id, "disabled", "disabled")
        if profile.indexer is None:
            return SyncResult(profile.id, "not_configured", "not_configured")
        config = profile.indexer
        now = self.clock()
        with self.database.write() as session:
            if not acquire_lease(session, profile.id, self.owner, now=now, lease_seconds=self.lease_seconds):
                logger.info("Connector %s: another synchronization run holds the lease; skipped", profile.id)
                return SyncResult(profile.id, "skipped_lease", "connecting", "another run holds the lease")
            state = session.get(ConnectorState, profile.id)
            previous = state.endpoint
            state.endpoint, state.tls_insecure = endpoint_label(config.url), not config.tls.verify
            state.status_detail = f"synchronizing with {state.endpoint}"
            if previous is not None and previous != state.endpoint:
                logger.warning("Connector %s: endpoint changed from %s to %s; the cursor is kept (same deployment)",
                               profile.id, previous, state.endpoint)
        if not config.tls.verify:
            logger.warning("Connector %s: TLS certificate verification is DISABLED (tls.verify: false)", profile.id)

        result = SyncResult(profile.id, "synced", "connecting")
        try:
            password = resolve_password(config, self.secrets)
            with IndexerClient(config, password, registry=self.registry, transport=self.transport) as client:
                self._pages(client, result, now)
        except ConnectorError as error:
            return self._failed(result, error.kind, error.message)
        except Exception as exc:  # database error or defect: recorded, logged with traceback, never hides the cursor
            logger.exception("Connector %s: internal error during synchronization", profile.id)
            return self._failed(result, "error", sanitize(f"internal error: {type(exc).__name__}: {exc}", self.registry))
        return self._succeeded(result)

    def _pages(self, client: IndexerClient, result: SyncResult, started: datetime) -> None:
        config = self.profile.indexer
        with self.database.read() as session:
            cursor = cursor_of(session.get(ConnectorState, self.profile.id))
            cursor_ms = session.get(ConnectorState, self.profile.id).cursor_event_ms
        if cursor is not None and cursor_ms is not None:
            gte = cursor_ms - config.overlap_seconds * 1000
        else:
            gte = int((started - timedelta(hours=config.initial_lookback_hours)).timestamp() * 1000)
        search_after = None
        new_pages = 0
        # Pages that end at or before the starting cursor only re-read the overlap (replays). They do not
        # count against max_pages_per_cycle; otherwise a dense overlap window would stall the cursor forever.
        # The re-read is finite: search_after moves strictly forward through the sorted window.
        while new_pages < config.max_pages_per_cycle:
            hits = client.page(gte_ms=gte, size=config.page_size, search_after=search_after)
            if not hits:
                return
            if any(h.sort is None or len(h.sort) != 2 for h in hits):
                raise ConnectorError(BAD_RESPONSE, f"{client.label}: search hits carry no sort values")
            self._commit_page(hits, result)
            result.pages += 1
            if cursor is None or _sort_key(hits[-1].sort) > _sort_key(cursor):
                new_pages += 1
            search_after = hits[-1].sort
            if len(hits) < config.page_size:
                return
        result.backlog = True

    def _commit_page(self, hits: list[Hit], result: SyncResult) -> None:
        now = self.clock()
        records, rejected = [], []
        for hit in hits:
            item = hit_to_record(hit)
            (rejected if isinstance(item, _Rejected) else records).append(item)
        with self.database.write() as session:
            runs = IngestionRunRepository(session)
            run_id = result.run_id
            if run_id is None:
                run = runs.start(
                    source_system=RUN_SOURCE_SYSTEM, source_name=self.profile.id,
                    source_path=f"{endpoint_label(self.profile.indexer.url)}/{self.profile.indexer.index_pattern}",
                    source_index=f"indexer:{self.profile.id}", source_format="indexer",
                    mapping_version=WAZUH_MAPPING_VERSION, batch_size=self.profile.indexer.page_size, started_at=now,
                )
                run_id = run.id
                runs.abandon_stale_runs(f"indexer:{self.profile.id}", inactive_since=now - self.stale_run_after,
                                        now=now, detected_by_run_id=run_id)
            stored = store_new_alerts(session, records, ingested_at=now, ingestion_run_id=run_id)
            new_rejections = 0
            for item in rejected:
                exists = session.scalar(select(ConnectorRejection.id).where(
                    ConnectorRejection.source_index == item.index, ConnectorRejection.source_doc_id == item.doc_id))
                if exists is None:
                    session.add(ConnectorRejection(
                        profile_id=self.profile.id, ingestion_run_id=run_id, source_index=item.index,
                        source_doc_id=item.doc_id, raw_record=item.raw, reason=item.reason, created_at=now))
                    new_rejections += 1
            replayed = stored.replayed + len(rejected) - new_rejections
            runs.add_counts(run_id, accepted=stored.accepted, replayed=replayed, rejected=new_rejections, at=now)
            state = session.get(ConnectorState, self.profile.id)
            if state.lease_owner != self.owner:
                raise ConnectorError("error", "the synchronization lease was lost; page not committed")
            last = hits[-1]
            current = cursor_of(state)
            if current is None or _sort_key(last.sort) > _sort_key(current):
                state.cursor_sort_json = json.dumps(last.sort)
                state.cursor_event_ms = int(last.sort[0])
                state.cursor_index, state.cursor_doc_id = last.index, last.doc_id
            state.alerts_ingested += stored.accepted
            state.lease_expires_at = now + timedelta(seconds=self.lease_seconds)
            state.updated_at = now
        result.run_id = run_id
        result.hits += len(hits)
        result.accepted += stored.accepted
        result.replayed += replayed
        result.rejected += new_rejections
        if rejected:
            logger.warning("Connector %s: %d documents without a usable _source recorded as rejections",
                           self.profile.id, len(rejected))

    # ------------------------------------------------------------------ outcome

    def _succeeded(self, result: SyncResult) -> SyncResult:
        now = self.clock()
        with self.database.write() as session:
            state = ensure_state(session, self.profile.id, now=now)
            status, detail = freshness(state.cursor_event_ms, now, self.profile.indexer.freshness_seconds)
            state.status, state.status_detail = status, detail
            state.last_success_at, state.consecutive_failures = now, 0
            state.next_attempt_at = now if result.backlog else now + timedelta(seconds=self.profile.poll_interval_seconds)
            state.updated_at = now
            if result.run_id is not None:
                IngestionRunRepository(session).finish(result.run_id, status="completed", finished_at=now)
            release_lease(session, self.profile.id, self.owner)
        result.status, result.detail = status, detail
        logger.info("Connector %s: %s; %d hits, %d new, %d replayed, %d rejected%s", self.profile.id, status, result.hits,
                    result.accepted, result.replayed, result.rejected, "; more pending" if result.backlog else "")
        return result

    def _failed(self, result: SyncResult, kind: str, message: str) -> SyncResult:
        now = self.clock()
        with self.database.write() as session:
            state = ensure_state(session, self.profile.id, now=now)
            failures = state.consecutive_failures + 1
            delay = min(self.profile.backoff_max_seconds, self.profile.backoff_initial_seconds * 2 ** min(failures - 1, 20))
            state.status, state.status_detail = kind, message
            state.last_error, state.last_error_at = message, now
            state.consecutive_failures, state.next_attempt_at = failures, now + timedelta(seconds=delay)
            state.updated_at = now
            if result.run_id is not None:
                IngestionRunRepository(session).finish(result.run_id, status="failed", finished_at=now, error=message)
            release_lease(session, self.profile.id, self.owner)
        result.outcome, result.status, result.detail = "failed", kind, message
        logger.error("Connector %s: %s: %s (attempt %d failed; next attempt in %ss; cursor unchanged)",
                     self.profile.id, kind, message, failures, delay)
        return result


def reset_lease(database: Database, profile_id: str) -> None:
    """Operator recovery: clear a lease left by a process that no longer exists."""
    with database.write() as session:
        session.execute(update(ConnectorState).where(ConnectorState.profile_id == profile_id)
                        .values(lease_owner=None, lease_expires_at=None))
