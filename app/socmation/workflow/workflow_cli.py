"""Command line for the workflow engine (run after the case engine).

Usage::

    python -m socmation.workflow.workflow_cli [--config config/socmation.yaml] [--database PATH]

Expires overdue approval requests, processes pending domain events
(notifications and playbooks), then retries failed notification deliveries.
Exit codes: 0 success, 1 engine error, 2 configuration or schema problem.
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
from socmation.workflow.approvals import ApprovalService
from socmation.workflow.engine import WorkflowEngine
from socmation.workflow.notifications import NotificationService


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Process domain events: notifications and playbooks.")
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
        expired = ApprovalService(database, expiry_hours=settings.workflow.approval_expiry_hours).expire_pending()
        summary = WorkflowEngine(database, workflow=settings.workflow, notifications=settings.notifications).process_pending()
        retried = NotificationService(database, config=settings.notifications).retry_pending()
    except SchemaNotCurrentError as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    except Exception as exc:
        print(f"FAIL workflow engine stopped: {type(exc).__name__}: {exc}", file=out)
        return 1
    finally:
        database.dispose()
    print(f"kill switch          {'ON' if settings.workflow.kill_switch else 'off'}", file=out)
    print(f"approvals expired    {expired}", file=out)
    print(f"events processed     {summary.events}", file=out)
    print(f"playbook runs        {summary.playbook_runs}", file=out)
    print(f"actions executed     {summary.executed}", file=out)
    print(f"approvals requested  {summary.approvals_requested}", file=out)
    print(f"skipped (kill sw.)   {summary.skipped_kill_switch}", file=out)
    print(f"actions failed       {summary.failed}", file=out)
    print(f"notifications        {summary.notifications} (suppressed {summary.notifications_suppressed})", file=out)
    print(f"deliveries retried   {retried}", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
