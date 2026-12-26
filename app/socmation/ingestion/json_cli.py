"""Command line for Wazuh JSON / JSONL file import (works without a Wazuh connection).

Usage::

    python -m socmation.ingestion.json_cli PATH [--format json|jsonl] [--config ...] [--database PATH]

Imported data is historical: it is never reported as live telemetry.
Exit codes: 0 completed, 1 run failed, 2 configuration or schema problem.
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging
from socmation.config.secrets import RedactionRegistry
from socmation.ingestion.csv_cli import _print_summary
from socmation.ingestion.csv_ingest import IngestionRunFailed
from socmation.ingestion.json_ingest import JsonIngestionService
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Import a Wazuh JSON or JSONL alert export (historical data).")
    parser.add_argument("path", type=Path)
    parser.add_argument("--format", choices=["json", "jsonl"], help="override detection by file extension")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path, help="override the database path from the config")
    parser.add_argument("--batch-size", type=int, help="override ingestion.json_batch_size")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}", file=out)
        return 2
    configure_logging(settings, RedactionRegistry())
    db_path = args.database or settings.database.path
    if not db_path.exists():
        print(f"FAIL database {db_path} does not exist; run: python -m socmation.persistence.migrate upgrade", file=out)
        return 2
    database = Database(db_path, busy_timeout_ms=settings.database.busy_timeout_ms)
    try:
        database.require_current_schema()
        service = JsonIngestionService(
            database, batch_size=args.batch_size or settings.ingestion.json_batch_size,
            max_document_bytes=settings.ingestion.json_max_document_bytes,
            stale_run_after=timedelta(seconds=settings.ingestion.stale_run_after_seconds),
        )
        try:
            summary = service.ingest(args.path, file_format=args.format)
        except IngestionRunFailed as exc:
            _print_summary(exc.summary, out)
            return 1
    except SchemaNotCurrentError as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    finally:
        database.dispose()
    _print_summary(summary, out)
    print("data         historical import (not live telemetry)", file=out)
    return 0 if summary.status == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
