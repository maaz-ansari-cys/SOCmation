"""Replay-safe storage of normalized JSON-source alerts, shared by the Indexer connector and file imports (M6).

Runs inside the caller's write transaction. A record whose ``(source_index,
source_doc_id)`` already exists, or that appears twice in the same batch, is a
replay and is not written again (the M1 identity rule and unique constraint).
CSV ingestion keeps its own M1 batch writer.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from socmation.ingestion.records import NormalizedRecord
from socmation.persistence.repositories import AlertRepository


@dataclass(frozen=True)
class StoreResult:
    accepted: int
    replayed: int
    alert_uids: tuple[str, ...]


def store_new_alerts(
    session, records: Sequence[NormalizedRecord], *, ingested_at: datetime, ingestion_run_id: int | None
) -> StoreResult:
    repo = AlertRepository(session)
    by_index: dict[str, list[str]] = defaultdict(list)
    for record in records:
        by_index[record.alert.source_index].append(record.alert.source_doc_id)
    existing = {(index, doc_id) for index, ids in by_index.items() for doc_id in repo.existing_doc_ids(index, ids)}
    new: list[NormalizedRecord] = []
    for record in records:
        key = (record.alert.source_index, record.alert.source_doc_id)
        if key in existing:
            continue
        existing.add(key)
        new.append(record)
    uids = repo.add_many(new, ingested_at=ingested_at, ingestion_run_id=ingestion_run_id)
    return StoreResult(accepted=len(new), replayed=len(records) - len(new), alert_uids=tuple(uids))
