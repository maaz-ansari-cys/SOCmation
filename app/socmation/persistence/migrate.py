"""Alembic migration helpers and command line.

Usage::

    python -m socmation.persistence.migrate upgrade   # create or upgrade the schema
    python -m socmation.persistence.migrate current   # show current and head revisions

Downgrades are intentionally not offered on the command line because they drop
tables and therefore evidence. Tests use ``downgrade()`` on temporary databases.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "socmation.yaml"


def alembic_config() -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    return config


def head_revision() -> str:
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    if head is None:  # pragma: no cover - the baseline migration always exists
        raise RuntimeError("no migrations found")
    return head


def current_revision(engine: Engine) -> str | None:
    with engine.connect() as connection:
        return MigrationContext.configure(connection).get_current_revision()


def _run(engine: Engine, action, revision: str) -> None:
    # The migration environment owns the transaction (it must switch foreign keys
    # off first), so hand it a connection that has not begun one.
    config = alembic_config()
    with engine.connect() as connection:
        config.attributes["connection"] = connection
        action(config, revision)


def upgrade(engine: Engine, revision: str = "head") -> None:
    _run(engine, command.upgrade, revision)


def downgrade(engine: Engine, revision: str) -> None:
    _run(engine, command.downgrade, revision)


def main(argv: list[str] | None = None) -> int:
    from socmation.config.loader import ConfigError, load_settings
    from socmation.persistence.database import create_sqlite_engine

    parser = argparse.ArgumentParser(description="Manage the SOCmation database schema.")
    parser.add_argument("action", choices=["upgrade", "current"], nargs="?", default="upgrade")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path, help="override the database path from the config")
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}")
        return 2
    path = args.database or settings.database.path
    if args.action == "upgrade":
        path.parent.mkdir(parents=True, exist_ok=True)
    elif not path.exists():
        print(f"database {path} does not exist")
        return 1
    engine = create_sqlite_engine(path, busy_timeout_ms=settings.database.busy_timeout_ms)
    try:
        if args.action == "upgrade":
            upgrade(engine)
        current = current_revision(engine)
    finally:
        engine.dispose()
    head = head_revision()
    print(f"database  {path}")
    print(f"current   {current}")
    print(f"head      {head}")
    return 0 if current == head else 1


if __name__ == "__main__":
    sys.exit(main())
