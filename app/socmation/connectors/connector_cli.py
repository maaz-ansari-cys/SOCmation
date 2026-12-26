"""Command line for connector profiles (M6). Read-only towards Wazuh; never prints secrets.

Usage::

    python -m socmation.connectors.connector_cli test   [--profile ID]   # connection diagnostics
    python -m socmation.connectors.connector_cli sync   [--profile ID]   # one synchronization run now
    python -m socmation.connectors.connector_cli status                  # health, freshness, cursor, imports
    python -m socmation.connectors.connector_cli agents [--profile ID]   # refresh the Server API agent inventory
    python -m socmation.connectors.connector_cli release-lease --profile ID

Exit codes: 0 success, 1 connection or synchronization failure, 2 configuration or schema problem.
``test`` does not need the database.
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging
from socmation.config.secrets import RedactionRegistry, default_resolver
from socmation.connectors.diagnostics import test_profile
from socmation.connectors.manager_api import AgentInventorySync
from socmation.connectors.state import get_state, historical_imports, status_view
from socmation.connectors.sync import IndexerSync, reset_lease
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.persistence.types import utc_now


def _profiles(settings, profile_id: str | None):
    profiles = [p for p in settings.connectors if profile_id is None or p.id == profile_id]
    if profile_id is not None and not profiles:
        raise ConfigError("connectors", [f"no connector profile with id {profile_id!r}"])
    return profiles


def _fmt(value) -> str:
    return value.isoformat(timespec="seconds") if hasattr(value, "isoformat") else ("-" if value is None else str(value))


def main(argv: list[str] | None = None, out=sys.stdout, *, transport=None) -> int:
    parser = argparse.ArgumentParser(description="Wazuh connector profiles: test, sync, status, agents.")
    parser.add_argument("command", choices=["test", "sync", "status", "agents", "release-lease"])
    parser.add_argument("--profile")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path)
    args = parser.parse_args(argv)
    registry = RedactionRegistry()
    try:
        settings = load_settings(args.config)
        profiles = _profiles(settings, args.profile)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}", file=out)
        return 2
    configure_logging(settings, registry)
    secrets = default_resolver(registry)
    if not settings.connectors:
        print("no connector profiles configured (connectors: [] in the configuration); status: not_configured", file=out)
        return 2 if args.command != "status" else 0

    if args.command == "test":
        code = 0
        for profile in profiles:
            report = test_profile(profile, secrets=secrets, registry=registry, transport=transport,
                                  probe_network=transport is None)
            print(f"profile {profile.id} ({profile.name})", file=out)
            for step in report.steps:
                print(f"  [{step.result:<4}] {step.name}: {step.message}", file=out)
            if report.field_types:
                print("  field mappings: " + ", ".join(f"{k}={'/'.join(v)}" for k, v in report.field_types.items()), file=out)
            print(f"  verdict: {report.verdict}", file=out)
            code = max(code, 1 if report.failed else 0)
        return code

    if args.command == "release-lease" and args.profile is None:
        print("FAIL release-lease needs --profile", file=out)
        return 2
    db_path = args.database or settings.database.path
    if not db_path.exists():
        print(f"FAIL database {db_path} does not exist; run: python -m socmation.persistence.migrate upgrade", file=out)
        return 2
    database = Database(db_path, busy_timeout_ms=settings.database.busy_timeout_ms)
    try:
        database.require_current_schema()
        if args.command == "release-lease":
            reset_lease(database, args.profile)
            print(f"lease of {args.profile} released", file=out)
            return 0
        if args.command == "sync":
            code = 0
            for profile in profiles:
                result = IndexerSync(database, profile, secrets=secrets, registry=registry, transport=transport,
                                     lease_seconds=settings.worker.lease_seconds,
                                     stale_run_after=timedelta(seconds=settings.ingestion.stale_run_after_seconds)).run()
                print(f"{profile.id}: {result.outcome} {result.status}; pages {result.pages}, hits {result.hits}, "
                      f"new {result.accepted}, replayed {result.replayed}, rejected {result.rejected}"
                      + ("; more pending" if result.backlog else "") + (f"; {result.detail}" if result.detail else ""),
                      file=out)
                code = max(code, 1 if result.outcome == "failed" else 0)
            return code
        if args.command == "agents":
            code = 0
            for profile in profiles:
                result = AgentInventorySync(database, profile, secrets=secrets, registry=registry, transport=transport).run()
                print(f"{profile.id}: server API {result.status}; {result.detail}", file=out)
                code = max(code, 0 if result.status in ("connected", "not_configured") else 1)
            return code
        now = utc_now()
        with database.read() as session:
            for profile in profiles:
                view = status_view(get_state(session, profile.id), profile, now)
                print(f"profile {view.profile_id} ({view.name})", file=out)
                print(f"  status         {view.status}{'  [LIVE]' if view.live else ''}", file=out)
                print(f"  detail         {view.detail or '-'}", file=out)
                if view.tls_insecure:
                    print("  WARNING        TLS certificate verification is disabled for this profile", file=out)
                print(f"  endpoint       {view.endpoint or '-'}", file=out)
                print(f"  newest alert   {_fmt(view.newest_alert_at)}", file=out)
                print(f"  cursor         {view.cursor or '-'}", file=out)
                print(f"  last success   {_fmt(view.last_success_at)}", file=out)
                print(f"  last attempt   {_fmt(view.last_attempt_at)}", file=out)
                print(f"  failures       {view.consecutive_failures}; next attempt {_fmt(view.next_attempt_at)}", file=out)
                print(f"  last error     {view.last_error or '-'}", file=out)
                print(f"  alerts stored  {view.alerts_ingested}", file=out)
                print(f"  server API     {view.manager_status or 'not checked'}; {view.manager_detail or '-'}", file=out)
            imports = historical_imports(session)
            if imports:
                print("historical imports (never live)", file=out)
                for run in imports:
                    print(f"  run {run.id} {run.source_system} {run.source_name} {run.status}: "
                          f"{run.rows_accepted} new, {run.rows_replayed} replayed, {run.rows_rejected} rejected", file=out)
        return 0
    except SchemaNotCurrentError as exc:
        print(f"FAIL {exc}", file=out)
        return 2
    finally:
        database.dispose()


if __name__ == "__main__":
    sys.exit(main())
