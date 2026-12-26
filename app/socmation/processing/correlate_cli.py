"""Command line for M3 processing: duplicate suppression, correlation and enrichment.

Usage::

    python -m socmation.processing.correlate_cli [--config config/socmation.yaml]
                                                 [--database PATH] [--batch-size N]

Exit codes: 0 success, 1 processing error, 2 configuration, inventory or schema problem.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging
from socmation.config.secrets import RedactionRegistry
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.processing.correlation_service import AlertCorrelationService
from socmation.processing.enrichment import AssetInventory, AssetInventoryError


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Deduplicate, correlate and enrich pending alerts.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path, help="override the database path from the config")
    parser.add_argument("--batch-size", type=int, help="override correlation.batch_size")
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}", file=out)
        return 2
    configure_logging(settings, RedactionRegistry())

    inventory = None
    if settings.enrichment.asset_inventory_path is not None:
        try:
            inventory = AssetInventory.load(settings.enrichment.asset_inventory_path)
        except AssetInventoryError as exc:
            print(f"FAIL {exc}", file=out)
            return 2

    db_path = args.database or settings.database.path
    if not db_path.exists():
        print(f"FAIL database {db_path} does not exist; run: python -m socmation.persistence.migrate upgrade", file=out)
        return 2
    database = Database(db_path, busy_timeout_ms=settings.database.busy_timeout_ms)
    try:
        database.require_current_schema()
        service = AlertCorrelationService(
            database, settings.correlation, asset_inventory=inventory, batch_size=args.batch_size
        )
        summary = service.process_pending()
    except SchemaNotCurrentError as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    except Exception as exc:  # committed batches remain
        print(f"FAIL processing stopped: {type(exc).__name__}: {exc}", file=out)
        return 1
    finally:
        database.dispose()

    print(f"config version   {summary.config_version}", file=out)
    print(f"processed        {summary.processed}", file=out)
    print(f"  original       {summary.originals}", file=out)
    print(f"  duplicate      {summary.duplicates}", file=out)
    print(f"  ineligible     {summary.ineligible}", file=out)
    print(f"  grouped        {summary.grouped}", file=out)
    print(f"  own group      {summary.own_group}", file=out)
    print(f"groups created   {summary.groups_created}", file=out)
    print(f"asset matches    {summary.asset_matches}", file=out)
    print(f"ingested_at used {summary.used_ingested_at}", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
