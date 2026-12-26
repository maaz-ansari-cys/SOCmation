"""Create the first administrator account.

Usage::

    python -m socmation.auth.users_cli bootstrap-admin USERNAME [--password-env VAR] [--database PATH]

The password is read with a hidden prompt, or from the environment variable
named by ``--password-env`` (for automation). It is never echoed or logged.
Further accounts are created by an administrator through the Service Layer
(``UserService.create_user``); the M7 UI will expose that.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from socmation.auth.users import UserError, UserService
from socmation.config.loader import ConfigError, load_settings
from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import DEFAULT_CONFIG


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="Manage SOCmation users.")
    sub = parser.add_subparsers(dest="command", required=True)
    boot = sub.add_parser("bootstrap-admin", help="create the first administrator (only when no users exist)")
    boot.add_argument("username")
    boot.add_argument("--password-env", help="read the password from this environment variable")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path)
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"FAIL configuration: {exc}", file=out)
        return 2
    if args.password_env:
        password = os.environ.get(args.password_env)
        if not password:
            print(f"FAIL environment variable {args.password_env} is not set", file=out)
            return 2
    else:
        password = getpass.getpass("New administrator password: ")
        if password != getpass.getpass("Repeat password: "):
            print("FAIL passwords do not match", file=out)
            return 2

    db_path = args.database or settings.database.path
    if not db_path.exists():
        print(f"FAIL database {db_path} does not exist", file=out)
        return 2
    database = Database(db_path, busy_timeout_ms=settings.database.busy_timeout_ms)
    try:
        database.require_current_schema()
        principal = UserService(database, min_password_length=settings.auth.min_password_length).bootstrap_admin(
            args.username, password
        )
    except (UserError, SchemaNotCurrentError) as exc:
        print(f"FAIL {exc}", file=out)
        return 1
    finally:
        database.dispose()
    print(f"created administrator {principal.name} (id {principal.user_id})", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
