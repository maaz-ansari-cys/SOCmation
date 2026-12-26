"""Command line for alert assessment (M2 decision D6: a separate step after ingestion).

Usage::

    python -m socmation.processing.assess_cli [--config config/socmation.yaml]
                                              [--database PATH] [--batch-size N]

Exit codes: 0 success, 1 assessment error, 2 configuration, schema or model problem.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging
from socmation.config.secrets import RedactionRegistry
from socmation.ml.registry import ModelLoadError, ModelRegistry
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.processing.assessment import AlertAssessmentService


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Assess (score, check coverage and prioritize) pending alerts.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path, help="override the database path from the config")
    parser.add_argument("--batch-size", type=int, help="override scoring.batch_size")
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
    try:
        registry = ModelRegistry.load(settings.models)
        registry.require_ready()
    except ModelLoadError as exc:
        print(f"FAIL models: {exc}", file=out)
        return 2

    database = Database(db_path, busy_timeout_ms=settings.database.busy_timeout_ms)
    try:
        database.require_current_schema()
        service = AlertAssessmentService(
            database, registry, settings.priority, batch_size=args.batch_size or settings.scoring.batch_size
        )
        summary = service.assess_pending()
    except SchemaNotCurrentError as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    except Exception as exc:  # report and exit non-zero; committed batches remain
        print(f"FAIL assessment stopped: {type(exc).__name__}: {exc}", file=out)
        return 1
    finally:
        database.dispose()

    print(f"model set        {summary.model_set_id}", file=out)
    print(f"priority config  {summary.priority_config_version}", file=out)
    print(f"assessed         {summary.assessed}", file=out)
    print(f"  scored         {summary.scored}", file=out)
    print(f"  not scoreable  {summary.not_scoreable}", file=out)
    print(f"  out of distr.  {summary.out_of_distribution}", file=out)
    print(f"  models disagree {summary.models_disagree}", file=out)
    for priority in ("P1", "P2", "P3", "P4"):
        print(f"{priority}               {summary.by_priority.get(priority, 0)}", file=out)
    for queue, count in sorted(summary.by_queue.items()):
        print(f"queue {queue:<16}{count}", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
