"""Command line for CSV ingestion (Requirement 4.1: an Administrator supplies a CSV file).

Usage::

    python -m socmation.ingestion.csv_cli PATH [--config config/socmation.yaml]
                                              [--database PATH] [--batch-size N]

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
from socmation.ingestion.csv_ingest import CsvIngestionService, IngestionRunFailed, IngestionSummary
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG


def _print_summary(summary: IngestionSummary, out) -> None:
    print(f"run          {summary.run_id}", file=out)
    print(f"status       {summary.status}", file=out)
    print(f"file         {summary.source_name}", file=out)
    print(f"format       {summary.source_format}", file=out)
    print(f"source_index {summary.source_index}", file=out)
    if summary.abandoned_run_ids:
        print(f"abandoned    earlier unfinished runs {list(summary.abandoned_run_ids)}", file=out)
    if summary.possibly_active_run_ids:
        print(f"note         runs {list(summary.possibly_active_run_ids)} may still be active; left unchanged", file=out)
    print(f"rows read    {summary.rows_read}", file=out)
    print(f"  accepted   {summary.rows_accepted}", file=out)
    print(f"  replayed   {summary.rows_replayed}", file=out)
    print(f"  rejected   {summary.rows_rejected}", file=out)
    if summary.error:
        print(f"error        {summary.error}", file=out)


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Ingest a CSV file of alerts into SOCmation.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path, help="override the database path from the config")
    parser.add_argument("--batch-size", type=int, help="override ingestion.csv_batch_size")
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
        batch_size = args.batch_size or settings.ingestion.csv_batch_size
        service = CsvIngestionService(
            database,
            batch_size=batch_size,
            stale_run_after=timedelta(seconds=settings.ingestion.stale_run_after_seconds),
        )
        try:
            summary = service.ingest(args.path)
        except IngestionRunFailed as exc:
            _print_summary(exc.summary, out)
            return 1
    except SchemaNotCurrentError as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    finally:
        database.dispose()
    _print_summary(summary, out)
    return 0 if summary.status == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
