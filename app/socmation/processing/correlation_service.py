"""M3 processing service: duplicate suppression, correlation and enrichment (tasks 14.1, 15.1, 16.1).

Three separate mechanisms:

* **Replay detection** (M1): the unique ``(source_index, source_doc_id)``
  constraint at ingestion. A replay never becomes an alert, so it never gets here.
* **Duplicate suppression** (Requirement 7): an eligible alert whose fingerprint
  matches an original alert in the same fixed duplicate window is linked to it
  (``is_duplicate_of``) and the original's ``occurrence_count`` is incremented.
  Duplicates are kept, never deleted.
* **Correlation** (Requirement 8): every non-duplicate alert joins the group for
  its correlation key and fixed correlation window, or a new group. Alerts with
  no complete key get a group of their own. Distinct alerts with the same key
  are grouped, not marked as duplicates.

Reference time: ``event_timestamp``, or ``ingested_at`` when the source has no
event time; the basis used is recorded per alert. Alerts are processed in
reference-time order, once each. Each batch is one atomic write transaction
that holds the write lock, so concurrent runs cannot process an alert twice.

Assessments (M2) are not read or modified. Dataset labels are never read.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from socmation.config.settings import CorrelationConfig
from socmation.persistence.database import Database
from socmation.persistence.models import Alert, AlertProcessing
from socmation.persistence.repositories import CorrelationRepository
from socmation.persistence.types import utc_now
from socmation.processing.correlation import correlation_config_version, correlation_key
from socmation.processing.dedup import DUPLICATE, INELIGIBLE, ORIGINAL, fingerprint, window_start
from socmation.processing.enrichment import (
    HISTORY_FIELDS,
    SOURCE_INTERNAL_HISTORY,
    AssetInventory,
    EnrichmentValue,
)

logger = logging.getLogger(__name__)


@dataclass
class CorrelationSummary:
    config_version: str
    processed: int = 0
    originals: int = 0
    duplicates: int = 0
    ineligible: int = 0
    grouped: int = 0
    own_group: int = 0
    groups_created: int = 0
    asset_matches: int = 0
    used_ingested_at: int = 0
    batches: int = 0


def reference_time(alert: Alert) -> tuple[str, datetime]:
    if alert.event_timestamp is not None:
        return "event_timestamp", alert.event_timestamp
    return "ingested_at", alert.ingested_at


class AlertCorrelationService:
    def __init__(
        self,
        database: Database,
        config: CorrelationConfig,
        *,
        asset_inventory: AssetInventory | None = None,
        batch_size: int | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.database = database
        self.config = config
        self.asset_inventory = asset_inventory
        self.batch_size = batch_size or config.batch_size
        if self.batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        self.clock = clock
        self.config_version = correlation_config_version(config)

    def process_pending(self) -> CorrelationSummary:
        summary = CorrelationSummary(self.config_version)
        while True:
            with self.database.write() as session:
                repository = CorrelationRepository(session)
                alerts = repository.pending_alerts(self.batch_size)
                if not alerts:
                    break
                now = self.clock()
                for alert in alerts:
                    self._process(repository, alert, now, summary)
            summary.batches += 1
        logger.info(
            "Correlation finished: %d processed, %d duplicates, %d grouped, %d in own group, %d groups created",
            summary.processed, summary.duplicates, summary.grouped, summary.own_group, summary.groups_created,
        )
        return summary

    # ------------------------------------------------------------------ internals

    def _process(self, repository: CorrelationRepository, alert: Alert, now: datetime, summary: CorrelationSummary) -> None:
        basis, moment = reference_time(alert)
        summary.processed += 1
        summary.used_ingested_at += int(basis == "ingested_at")

        # Duplicate suppression
        result = fingerprint(alert)
        dedup_window = None
        if not result.eligible:
            dedup_status, dedup_reason = INELIGIBLE, result.reason
            summary.ineligible += 1
        else:
            dedup_window = window_start(moment, self.config.duplicate_window_seconds)
            primary = repository.find_primary(result.fingerprint, dedup_window, self.config_version)
            if primary is not None:
                repository.mark_duplicate(alert.alert_uid, result.fingerprint, primary)
                dedup_status = DUPLICATE
                dedup_reason = f"same fingerprint as alert {primary} in the duplicate window starting {dedup_window.isoformat()}"
                summary.duplicates += 1
            else:
                repository.mark_original(alert.alert_uid, result.fingerprint)
                dedup_status, dedup_reason = ORIGINAL, "first alert with this fingerprint in its duplicate window"
                summary.originals += 1

        # Correlation (non-duplicates only; a duplicate is represented by its original)
        if dedup_status == DUPLICATE:
            group_status, correlation_reason = "not_grouped_duplicate", "duplicate; represented by its original alert's group"
        else:
            key = correlation_key(alert, self.config.key_strategies)
            start = window_start(moment, self.config.correlation_window_seconds)
            end = start + timedelta(seconds=self.config.correlation_window_seconds)
            group = repository.find_group(self.config_version, key.key, start) if key.key is not None else None
            if group is not None:
                repository.add_to_group(group, moment)
            else:
                group = repository.create_group(
                    config_version=self.config_version, correlation_key=key.key, key_strategy=key.strategy,
                    window_start=start, window_end=end, first_alert_time=moment, created_at=now,
                )
                summary.groups_created += 1
            repository.set_group(alert.alert_uid, group.id)
            if key.key is not None:
                group_status, correlation_reason = "grouped", f"{key.reason}; window starting {start.isoformat()}"
                summary.grouped += 1
            else:
                group_status, correlation_reason = "own_group", key.reason
                summary.own_group += 1

        # Enrichment from authorized local sources
        values: list[EnrichmentValue] = []
        if self.asset_inventory is not None:
            matched = self.asset_inventory.lookup(alert)
            summary.asset_matches += int(bool(matched))
            values.extend(matched)
        for field in HISTORY_FIELDS:
            value = getattr(alert, field)
            if value is None:
                continue
            count, first_seen = repository.history(field, value, moment)
            values.append(EnrichmentValue(SOURCE_INTERNAL_HISTORY, f"{field}.prior_alert_count", str(count), "alerts"))
            if first_seen is not None:
                values.append(
                    EnrichmentValue(SOURCE_INTERNAL_HISTORY, f"{field}.first_seen", first_seen.isoformat(), "alerts")
                )
        repository.add_enrichments(alert.alert_uid, values, now)

        repository.add_processing(
            AlertProcessing(
                alert_uid=alert.alert_uid,
                config_version=self.config_version,
                processed_at=now,
                time_basis=basis,
                reference_time=moment,
                dedup_status=dedup_status,
                dedup_reason=dedup_reason,
                dedup_window_start=dedup_window,
                group_status=group_status,
                correlation_reason=correlation_reason,
            )
        )
