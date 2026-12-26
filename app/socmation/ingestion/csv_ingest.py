"""CSV ingestion service (Requirements 4.1-4.3, 6.x, and replay safety from decision D3).

Accounting rules, enforced per batch inside one atomic transaction:

* Every data row read is counted exactly once, as **accepted** (new alert
  stored), **replayed** (an earlier run already stored this row as an alert or
  a rejection; nothing is written again) or **rejected** (new rejection stored
  with the exact row text and the reason).
* The run's counters are updated in the same transaction as the rows they
  describe, so a rolled-back batch leaves neither rows nor counts behind.
* Re-running or resuming an identical file therefore never duplicates alerts
  or rejections. Summed over all runs of a source, ``rows_accepted`` equals the
  number of alerts and ``rows_rejected`` the number of rejections for it.

File-level problems (unreadable, not UTF-8, empty, header without a required
column, file changed while reading) end the run as ``failed`` and are returned
in the summary. Unexpected errors (database errors, defects) also mark the run
``failed`` and are re-raised as ``IngestionRunFailed``.

Interrupted runs: a process that stops without finishing leaves its run
``running``. When the same source (same content identity) is ingested again,
earlier ``running`` runs with no committed activity for ``stale_run_after`` are
marked ``abandoned`` in the transaction that starts the new run. Their counters,
alerts and rejections are not touched; the new run replays their committed rows.
More recent ``running`` runs are left alone and reported as possibly active;
concurrent runs of one source stay correct because every batch takes the write
lock and skips rows that already exist.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import islice
from pathlib import Path

from socmation.ingestion.csv_source import CsvFileError, CsvFileInfo, CsvReader, CsvRecord, inspect_csv_file
from socmation.ingestion.normalizer import CSV_MAPPING_VERSION, CSV_REQUIRED_COLUMNS, normalize_csv_row
from socmation.ingestion.records import RAW_FORMAT_CSV, NormalizedRecord, RawRecord
from socmation.persistence.database import Database
from socmation.persistence.repositories import (
    AlertRepository,
    IngestionRunRepository,
    RejectionInput,
    RejectionRepository,
)
from socmation.persistence.types import utc_now

logger = logging.getLogger(__name__)

SOURCE_SYSTEM_CSV = "csv"


@dataclass(frozen=True)
class IngestionSummary:
    run_id: int
    status: str
    source_name: str
    source_index: str | None
    source_sha256: str | None
    rows_read: int
    rows_accepted: int
    rows_replayed: int
    rows_rejected: int
    error: str | None
    source_format: str | None = None
    abandoned_run_ids: tuple[int, ...] = ()
    possibly_active_run_ids: tuple[int, ...] = ()


class IngestionRunFailed(RuntimeError):
    """An unexpected error stopped the run. The run is recorded as failed; committed batches remain."""

    def __init__(self, summary: IngestionSummary) -> None:
        self.summary = summary
        super().__init__(f"ingestion run {summary.run_id} failed: {summary.error}")


def _batched(records: Iterable[CsvRecord], size: int) -> Iterator[list[CsvRecord]]:
    iterator = iter(records)
    while batch := list(islice(iterator, size)):
        yield batch


def structural_rejection(record: CsvRecord, header: list[str]) -> RejectionInput | None:
    """Reason a row cannot become an alert at all (Requirement 4.2), or None."""
    if record.values is None:
        return RejectionInput(record.number, record.raw_text, None, record.error or "CSV parse error")
    if len(record.values) == 0 or record.values == [""] and len(header) > 1:
        return RejectionInput(record.number, record.raw_text, None, "empty row")
    if len(record.values) != len(header):
        missing = [c for c in CSV_REQUIRED_COLUMNS if header.index(c) >= len(record.values)]
        reason = f"row has {len(record.values)} fields; the header has {len(header)}"
        if missing:
            reason += f"; missing required columns {missing}"
        return RejectionInput(record.number, record.raw_text, ",".join(missing) or None, reason)
    return None


def source_format_of(info: CsvFileInfo) -> str:
    return "csv+gzip" if info.compressed else "csv"


class CsvIngestionService:
    def __init__(
        self,
        database: Database,
        *,
        batch_size: int = 1000,
        stale_run_after: timedelta = timedelta(seconds=300),
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        if stale_run_after <= timedelta(0):
            raise ValueError("stale_run_after must be positive")
        self.database = database
        self.batch_size = batch_size
        self.stale_run_after = stale_run_after
        self.clock = clock
        self._abandoned: tuple[int, ...] = ()
        self._active: tuple[int, ...] = ()

    # ------------------------------------------------------------------ public

    def ingest(self, path: str | Path) -> IngestionSummary:
        path = Path(path)
        self._abandoned, self._active = (), ()
        try:
            info = inspect_csv_file(path)
        except CsvFileError as exc:
            run_id = self._start_run(path, None)
            return self._fail(run_id, str(exc))

        run_id = self._start_run(path, info)
        logger.info("Ingestion run %s started for %s (%s)", run_id, info.name, info.source_index)
        try:
            with CsvReader(path) as reader:
                missing = [c for c in CSV_REQUIRED_COLUMNS if c not in reader.header]
                if missing:
                    return self._fail(run_id, f"header is missing required columns {missing}")
                with self.database.write() as session:
                    IngestionRunRepository(session).set_header(
                        run_id, reader.header_text, reader.header, at=self.clock()
                    )
                for batch in _batched(reader.records(), self.batch_size):
                    self._write_batch(run_id, info.source_index, reader.header, batch)
                if reader.content_sha256() != info.sha256:
                    return self._fail(
                        run_id,
                        "file content changed during ingestion; committed rows reflect the changed content "
                        "and are recorded under the original hash",
                    )
        except CsvFileError as exc:
            return self._fail(run_id, str(exc))
        except Exception as exc:
            logger.exception("Ingestion run %s stopped by an unexpected error", run_id)
            summary = self._fail(run_id, f"{type(exc).__name__}: {exc}")
            raise IngestionRunFailed(summary) from exc
        return self._finish(run_id, "completed", None)

    # ------------------------------------------------------------------ internals

    def _start_run(self, path: Path, info: CsvFileInfo | None) -> int:
        now = self.clock()
        with self.database.write() as session:
            runs = IngestionRunRepository(session)
            run = runs.start(
                source_system=SOURCE_SYSTEM_CSV,
                source_name=path.name,
                source_path=str(path.resolve()),
                source_sha256=info.sha256 if info else None,
                source_index=info.source_index if info else None,
                source_format=source_format_of(info) if info else None,
                mapping_version=CSV_MAPPING_VERSION,
                batch_size=self.batch_size,
                started_at=now,
            )
            if info is not None:
                abandoned, active = runs.abandon_stale_runs(
                    info.source_index, inactive_since=now - self.stale_run_after, now=now, detected_by_run_id=run.id
                )
                self._abandoned, self._active = tuple(abandoned), tuple(active)
            run_id = run.id
        if self._abandoned:
            logger.warning(
                "Ingestion run %s marked earlier unfinished runs %s of %s as abandoned",
                run_id, list(self._abandoned), path.name,
            )
        if self._active:
            logger.warning(
                "Ingestion run %s: runs %s of the same source are still running and may be active; left unchanged",
                run_id, list(self._active),
            )
        return run_id

    def _write_batch(self, run_id: int, source_index: str, header: list[str], batch: list[CsvRecord]) -> None:
        candidates: list[NormalizedRecord] = []
        rejections: list[RejectionInput] = []
        for record in batch:
            rejection = structural_rejection(record, header)
            if rejection is not None:
                rejections.append(rejection)
                continue
            raw = RawRecord(SOURCE_SYSTEM_CSV, source_index, str(record.number), record.raw_text, RAW_FORMAT_CSV)
            candidates.append(normalize_csv_row(raw, header, record.values))

        now = self.clock()
        numbers = [record.number for record in batch]
        with self.database.write() as session:
            alerts = AlertRepository(session)
            rejected = RejectionRepository(session)
            seen_alerts = {int(doc_id) for doc_id in alerts.existing_doc_ids(source_index, [str(n) for n in numbers])}
            seen_rejections = rejected.existing_row_numbers(source_index, numbers)
            seen = seen_alerts | seen_rejections

            new_alerts = [c for c in candidates if int(c.alert.source_doc_id) not in seen]
            new_rejections = [r for r in rejections if r.row_number not in seen]
            replayed = len(batch) - len(new_alerts) - len(new_rejections)

            alerts.add_many(new_alerts, ingested_at=now, ingestion_run_id=run_id)
            rejected.add_many(new_rejections, source_index=source_index, ingestion_run_id=run_id, created_at=now)
            IngestionRunRepository(session).add_counts(
                run_id, accepted=len(new_alerts), replayed=replayed, rejected=len(new_rejections), at=now
            )
        if new_rejections:
            logger.warning(
                "Ingestion run %s rejected rows %s", run_id, [r.row_number for r in new_rejections][:20]
            )
        logger.debug(
            "Ingestion run %s batch: %d accepted, %d replayed, %d rejected",
            run_id, len(new_alerts), replayed, len(new_rejections),
        )

    def _fail(self, run_id: int, error: str) -> IngestionSummary:
        logger.error("Ingestion run %s failed: %s", run_id, error)
        return self._finish(run_id, "failed", error)

    def _finish(self, run_id: int, status: str, error: str | None) -> IngestionSummary:
        with self.database.write() as session:
            runs = IngestionRunRepository(session)
            runs.finish(run_id, status=status, finished_at=self.clock(), error=error)
            run = runs.get(run_id)
            summary = IngestionSummary(
                run_id=run.id,
                status=run.status,
                source_name=run.source_name,
                source_index=run.source_index,
                source_sha256=run.source_sha256,
                rows_read=run.rows_read,
                rows_accepted=run.rows_accepted,
                rows_replayed=run.rows_replayed,
                rows_rejected=run.rows_rejected,
                error=run.error,
                source_format=run.source_format,
                abandoned_run_ids=self._abandoned,
                possibly_active_run_ids=self._active,
            )
        if status == "completed":
            logger.info(
                "Ingestion run %s completed: %d read, %d accepted, %d replayed, %d rejected",
                run_id, summary.rows_read, summary.rows_accepted, summary.rows_replayed, summary.rows_rejected,
            )
        return summary
