"""Command line for the automatic case engine (run after assessment and correlation).

Usage::

    python -m socmation.cases.cases_cli [--config config/socmation.yaml] [--database PATH]

Exit codes: 0 success, 1 engine error, 2 configuration or schema problem.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging
from socmation.config.secrets import RedactionRegistry
from socmation.cases.engine import CaseEngine
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Create and update cases from assessed, correlated alerts.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path)
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}", file=out)
        return 2
    configure_logging(settings, RedactionRegistry())
    db_path = args.database or settings.database.path
    if not db_path.exists():
        print(f"FAIL database {db_path} does not exist", file=out)
        return 2
    database = Database(db_path, busy_timeout_ms=settings.database.busy_timeout_ms)
    try:
        database.require_current_schema()
        summary = CaseEngine(
            database, create_min_priority=settings.cases.create_min_priority, batch_size=settings.cases.batch_size,
            checklists=settings.checklists,
        ).evaluate_pending()
    except SchemaNotCurrentError as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    except Exception as exc:
        print(f"FAIL case engine stopped: {type(exc).__name__}: {exc}", file=out)
        return 1
    finally:
        database.dispose()
    print(f"evaluated         {summary.evaluated}", file=out)
    print(f"cases created     {summary.cases_created}", file=out)
    print(f"attached          {summary.attached}", file=out)
    print(f"group members     {summary.group_members_attached}", file=out)
    print(f"already attached  {summary.already_attached}", file=out)
    print(f"duplicates        {summary.duplicates}", file=out)
    print(f"not qualifying    {summary.not_qualifying}", file=out)
    print(f"priority raised   {summary.priority_raised}", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
