"""Wazuh JSON / JSONL file import (M6; Requirements 6.x, replay safety as in M1).

Works without any connection to Wazuh. Accepted inputs (optionally gzip-compressed):

* **JSONL** (``.jsonl``, ``.ndjson``, ``.log``, e.g. the manager's ``alerts.json``):
  one JSON object per line. Blank lines are skipped and not counted.
* **JSON** (``.json``): an array of objects, an OpenSearch search response
  (``{"hits": {"hits": [...]}}``) or a single alert object. JSON files are
  parsed in memory, up to ``ingestion.json_max_document_bytes``; use JSONL for
  larger exports.

Each record is either an Indexer hit (``_index``, ``_id``, ``_source``) or a
bare Wazuh alert object.

Identity (decision recorded in docs/m6-verification.md):

* Indexer hit: ``(source_index, source_doc_id) = (_index, _id)``, the same
  identity the live connector uses, so a hit imported from a file and later
  read live is stored once.
* Bare alert (no Indexer id, e.g. ``alerts.json``): no Indexer id is invented.
  ``source_index`` is ``wazuh-export`` and ``source_doc_id`` is
  ``sha256:<hash of the canonical JSON of the alert>``. Re-importing the same
  alert from any file (re-export, a grown ``alerts.json``) is a replay. The same
  alert later read from the Indexer has a different identity and is stored
  again; M3 duplicate suppression then links it as a duplicate.

Raw record: a bare alert keeps its exact JSONL line (or, from a JSON file, its
compact serialization in source key order); an Indexer hit keeps its
``_source`` serialized the same way. Malformed lines or elements become
rejections with the line or element number, kept per file
(``source_index = <format>:<file sha256>``), so re-importing the same file
replays them. Batches are atomic and counted exactly once, as in CSV ingestion.
"""

from __future__ import annotations

import codecs
import gzip
import hashlib
import json
import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import islice
from pathlib import Path

from socmation.ingestion.csv_ingest import IngestionRunFailed, IngestionSummary
from socmation.ingestion.normalizer import WAZUH_MAPPING_VERSION, normalize_wazuh
from socmation.ingestion.records import RAW_FORMAT_JSON, NormalizedRecord, RawRecord
from socmation.ingestion.store import store_new_alerts
from socmation.persistence.database import Database
from socmation.persistence.repositories import IngestionRunRepository, RejectionInput, RejectionRepository
from socmation.persistence.types import utc_now

logger = logging.getLogger(__name__)

RUN_SOURCE_SYSTEM = "wazuh_file"
EXPORT_SOURCE_INDEX = "wazuh-export"
JSONL_SUFFIXES = (".jsonl", ".ndjson", ".log")
_GZIP_MAGIC = b"\x1f\x8b"
_CHUNK = 1 << 20


class JsonFileError(Exception):
    """The file cannot be used at all (unreadable, not UTF-8, invalid JSON document, too large, unknown format)."""


@dataclass(frozen=True)
class JsonRecord:
    number: int
    raw_text: str
    value: object
    error: str | None = None


def detect_format(path: Path, override: str | None = None) -> str:
    if override is not None:
        if override not in ("json", "jsonl"):
            raise JsonFileError("format must be json or jsonl")
        return override
    name = path.name.lower()
    if name.endswith(".gz"):
        name = name[:-3]
    if name.endswith(JSONL_SUFFIXES):
        return "jsonl"
    if name.endswith(".json"):
        return "json"
    raise JsonFileError(f"cannot tell the format of {path.name}; use --format json or --format jsonl")


def _is_gzip(path: Path) -> bool:
    with open(path, "rb") as handle:
        return handle.read(2) == _GZIP_MAGIC


def _open(path: Path):
    return gzip.open(path, "rb") if _is_gzip(path) else open(path, "rb")


def file_sha256(path: Path) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    try:
        with _open(path) as handle:
            while chunk := handle.read(_CHUNK):
                try:
                    decoder.decode(chunk)
                except UnicodeDecodeError:
                    raise JsonFileError(f"file is not valid UTF-8 near byte {size}") from None
                digest.update(chunk)
                size += len(chunk)
            decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        raise JsonFileError("file ends inside a UTF-8 sequence") from None
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise JsonFileError(f"cannot read {path.name}: {exc}") from None
    if size == 0:
        raise JsonFileError("file is empty")
    return digest.hexdigest(), size


def jsonl_records(path: Path, digest) -> Iterator[JsonRecord]:
    with _open(path) as handle:
        for number, line in enumerate(handle, start=1):
            digest.update(line)
            text = line.decode("utf-8")
            if number == 1 and text.startswith("\ufeff"):
                text = text[1:]
            text = text.rstrip("\r\n")
            if not text.strip():
                continue
            try:
                value = json.loads(text)
            except (json.JSONDecodeError, RecursionError) as exc:
                yield JsonRecord(number, text, None, f"invalid JSON: {exc}")
                continue
            yield JsonRecord(number, text, value)


def json_records(path: Path, max_bytes: int, digest) -> Iterator[JsonRecord]:
    with _open(path) as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise JsonFileError(f"JSON document is larger than {max_bytes} bytes; export as JSONL instead")
    digest.update(data)
    text = data.decode("utf-8").lstrip("\ufeff")
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise JsonFileError(f"file is not a valid JSON document: {exc}") from None
    if isinstance(document, dict) and isinstance(document.get("hits"), dict) and isinstance(document["hits"].get("hits"), list):
        items = document["hits"]["hits"]
    elif isinstance(document, list):
        items = document
    elif isinstance(document, dict):
        items = [document]
    else:
        raise JsonFileError("JSON document must be an array, a search response or an alert object")
    for number, item in enumerate(items, start=1):
        yield JsonRecord(number, json.dumps(item, ensure_ascii=False, separators=(",", ":")), item)


def canonical_sha256(value: dict) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def to_record(item: JsonRecord) -> NormalizedRecord | str:
    """A normalized record, or the rejection reason."""
    if item.error is not None:
        return item.error
    value = item.value
    if not isinstance(value, dict):
        return f"record is a JSON {type(value).__name__}, not an object"
    if "_source" in value or "_id" in value:
        index, doc_id, source = value.get("_index"), value.get("_id"), value.get("_source")
        if not (isinstance(index, str) and index and isinstance(doc_id, str) and doc_id):
            return "Indexer hit without _index and _id"
        if not isinstance(source, dict):
            return "Indexer hit without a _source object"
        raw = RawRecord("wazuh", index, doc_id, json.dumps(source, ensure_ascii=False, separators=(",", ":")),
                        RAW_FORMAT_JSON)
    else:
        raw = RawRecord("wazuh", EXPORT_SOURCE_INDEX, f"sha256:{canonical_sha256(value)}", item.raw_text, RAW_FORMAT_JSON)
    return NormalizedRecord(alert=normalize_wazuh(raw))


class JsonIngestionService:
    def __init__(
        self, database: Database, *, batch_size: int = 1000, max_document_bytes: int = 256 * 1024 * 1024,
        stale_run_after: timedelta = timedelta(seconds=300), clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        self.database = database
        self.batch_size = batch_size
        self.max_document_bytes = max_document_bytes
        self.stale_run_after = stale_run_after
        self.clock = clock

    def ingest(self, path: str | Path, *, file_format: str | None = None) -> IngestionSummary:
        path = Path(path)
        try:
            fmt = detect_format(path, file_format)
            sha, _ = file_sha256(path)
            compressed = _is_gzip(path)
        except (JsonFileError, OSError) as exc:
            run_id = self._start(path, None, None, None)
            return self._finish(run_id, "failed", str(exc))
        file_index = f"{fmt}:{sha}"
        run_id = self._start(path, sha, file_index, fmt + ("+gzip" if compressed else ""))
        digest = hashlib.sha256()
        try:
            records = jsonl_records(path, digest) if fmt == "jsonl" else json_records(path, self.max_document_bytes, digest)
            iterator = iter(records)
            while batch := list(islice(iterator, self.batch_size)):
                self._write_batch(run_id, file_index, batch)
            if digest.hexdigest() != sha:
                return self._finish(run_id, "failed", "file content changed during import; committed records reflect "
                                                      "the changed content and are recorded under the original hash")
        except JsonFileError as exc:
            return self._finish(run_id, "failed", str(exc))
        except Exception as exc:
            logger.exception("JSON import run %s stopped by an unexpected error", run_id)
            raise IngestionRunFailed(self._finish(run_id, "failed", f"{type(exc).__name__}: {exc}")) from exc
        return self._finish(run_id, "completed", None)

    def _start(self, path: Path, sha: str | None, file_index: str | None, source_format: str | None) -> int:
        now = self.clock()
        with self.database.write() as session:
            runs = IngestionRunRepository(session)
            run = runs.start(source_system=RUN_SOURCE_SYSTEM, source_name=path.name, source_path=str(path.resolve()),
                             source_sha256=sha, source_index=file_index, source_format=source_format,
                             mapping_version=WAZUH_MAPPING_VERSION, batch_size=self.batch_size, started_at=now)
            if file_index is not None:
                runs.abandon_stale_runs(file_index, inactive_since=now - self.stale_run_after, now=now,
                                        detected_by_run_id=run.id)
            return run.id

    def _write_batch(self, run_id: int, file_index: str, batch: list[JsonRecord]) -> None:
        records, rejections = [], []
        for item in batch:
            result = to_record(item)
            if isinstance(result, str):
                rejections.append(RejectionInput(item.number, item.raw_text, None, result))
            else:
                records.append(result)
        now = self.clock()
        with self.database.write() as session:
            rejected = RejectionRepository(session)
            seen = rejected.existing_row_numbers(file_index, [r.row_number for r in rejections])
            new_rejections = [r for r in rejections if r.row_number not in seen]
            stored = store_new_alerts(session, records, ingested_at=now, ingestion_run_id=run_id)
            rejected.add_many(new_rejections, source_index=file_index, ingestion_run_id=run_id, created_at=now)
            IngestionRunRepository(session).add_counts(
                run_id, accepted=stored.accepted, replayed=stored.replayed + len(rejections) - len(new_rejections),
                rejected=len(new_rejections), at=now,
            )
        if new_rejections:
            logger.warning("JSON import run %s rejected records %s", run_id, [r.row_number for r in new_rejections][:20])

    def _finish(self, run_id: int, status: str, error: str | None) -> IngestionSummary:
        if error:
            logger.error("JSON import run %s failed: %s", run_id, error)
        with self.database.write() as session:
            runs = IngestionRunRepository(session)
            runs.finish(run_id, status=status, finished_at=self.clock(), error=error)
            run = runs.get(run_id)
            return IngestionSummary(
                run_id=run.id, status=run.status, source_name=run.source_name, source_index=run.source_index,
                source_sha256=run.source_sha256, rows_read=run.rows_read, rows_accepted=run.rows_accepted,
                rows_replayed=run.rows_replayed, rows_rejected=run.rows_rejected, error=run.error,
                source_format=run.source_format,
            )
