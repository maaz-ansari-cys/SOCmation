"""Administrative operations behind the Integrations screen (M7): historical file upload and the web health check.

* ``import_upload`` (Admin only): stores the uploaded file under
  ``<database directory>/uploads/<UTC time>-<sha8>/<name>`` (the Docker data
  volume), then runs the existing M1 CSV or M6 JSON/JSONL ingestion service on
  that path. Provenance (file name, path, content hash, format) is recorded by
  those services; replays of the same content are skipped by their identity
  rules. The upload is audited (``ingest.upload``). Imported data is historical.
* ``run_health_check``: the read-only M6 connection test (DNS, TCP, TLS,
  authentication, indices, fields) with the reader credentials from the
  environment. It writes nothing to the database and never touches connector
  state or the worker. Profiles with ``tls.verify: false`` are refused.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta
from pathlib import Path

from socmation.audit.writer import AuditWriter
from socmation.auth.principal import AuthorizationError, Principal
from socmation.config.logging_setup import redact
from socmation.config.secrets import EnvSecretProvider, RedactionRegistry, default_resolver
from socmation.config.settings import Settings, WazuhProfile
from socmation.connectors.diagnostics import Report, test_profile
from socmation.ingestion.csv_ingest import CsvIngestionService, IngestionRunFailed, IngestionSummary
from socmation.ingestion.json_ingest import JsonIngestionService
from socmation.persistence.database import Database

CSV_SUFFIXES = (".csv", ".csv.gz")
JSON_SUFFIXES = (".json", ".jsonl", ".ndjson", ".log", ".json.gz", ".jsonl.gz", ".ndjson.gz", ".log.gz")
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


class UploadError(ValueError):
    pass


def safe_name(name: str) -> str:
    base = Path(name.replace("\\", "/")).name
    cleaned = _SAFE.sub("_", base).strip("._") or "upload"
    return cleaned[:120]


def upload_kind(name: str) -> str:
    lower = name.lower()
    if lower.endswith(CSV_SUFFIXES):
        return "csv"
    if lower.endswith(JSON_SUFFIXES):
        return "json"
    raise UploadError("accepted files: .csv, .json, .jsonl, .ndjson or .log, optionally gzip-compressed (.gz)")


def require_admin(principal: Principal, operation: str) -> None:
    if principal.role != "admin":
        raise AuthorizationError(principal, operation)


def import_upload(
    database: Database, settings: Settings, principal: Principal, name: str, data: bytes, *, now: datetime,
    json_format: str | None = None,
) -> IngestionSummary:
    require_admin(principal, "ingest.upload")
    kind = upload_kind(name)
    if not data:
        raise UploadError("the file is empty")
    digest = hashlib.sha256(data).hexdigest()
    folder = settings.database.path.parent / "uploads" / f"{now:%Y%m%dT%H%M%S}Z-{digest[:8]}"
    folder.mkdir(parents=True, exist_ok=True)  # same second and same content: identical bytes
    path = folder / safe_name(name)
    path.write_bytes(data)
    stale = timedelta(seconds=settings.ingestion.stale_run_after_seconds)
    try:
        if kind == "csv":
            summary = CsvIngestionService(database, batch_size=settings.ingestion.csv_batch_size, stale_run_after=stale).ingest(path)
        else:
            summary = JsonIngestionService(database, batch_size=settings.ingestion.json_batch_size,
                                           max_document_bytes=settings.ingestion.json_max_document_bytes,
                                           stale_run_after=stale).ingest(path, file_format=json_format)
    except IngestionRunFailed as exc:
        summary = exc.summary
    with database.write() as session:
        AuditWriter(session).append(
            actor=principal.audit_name, actor_role=principal.role, action="ingest.upload", target_type="ingestion_run",
            target_id=summary.run_id, outcome="success" if summary.status == "completed" else "rejected",
            detail={"file": path.name, "upload_sha256": digest, "kind": kind, "status": summary.status,
                    "accepted": summary.rows_accepted, "replayed": summary.rows_replayed, "rejected": summary.rows_rejected},
            at=now,
        )
    return summary


def secret_configured(name: str | None) -> bool | None:
    """Whether the referenced secret is set in the environment. Never returns the value."""
    if name is None:
        return None
    return EnvSecretProvider().get(name) is not None


def run_health_check(principal: Principal, profile: WazuhProfile) -> tuple[Report, RedactionRegistry]:
    if principal.role not in ("lead", "admin"):
        raise AuthorizationError(principal, "connector.health_check")
    if profile.indexer is None:
        raise UploadError("this profile has no Indexer endpoint")
    if not profile.indexer.tls.verify:
        raise UploadError("the web health check refuses profiles with tls.verify: false; enable certificate verification")
    registry = RedactionRegistry()
    report = test_profile(profile, secrets=default_resolver(registry), registry=registry, probe_network=True)
    for step in report.steps:
        step.message = redact(step.message, registry)
    return report, registry
