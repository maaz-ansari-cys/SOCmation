"""Alembic environment for SOCmation.

The connection is normally supplied by ``socmation.persistence.migrate`` through
``config.attributes["connection"]``. When run through the ``alembic`` command
line, ``sqlalchemy.url`` from ``alembic.ini`` (or ``-x database=PATH``) is used.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context

from socmation.persistence.database import create_sqlite_engine
from socmation.persistence.models import Base

config = context.config
target_metadata = Base.metadata

if config.config_file_name is not None and config.attributes.get("connection") is None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)


def _configure(**kwargs) -> None:
    context.configure(target_metadata=target_metadata, render_as_batch=True, **kwargs)


def _database_path() -> str:
    path = context.get_x_argument(as_dictionary=True).get("database")
    if path:
        return path
    from socmation.config.loader import load_settings
    from socmation.persistence.migrate import DEFAULT_CONFIG

    return str(load_settings(DEFAULT_CONFIG).database.path)


def run_migrations_offline() -> None:
    _configure(url=f"sqlite:///{_database_path()}", literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def _run_on(connection) -> None:
    """Run migrations in one transaction with foreign keys off, as SQLite requires for table rebuilds.

    ``PRAGMA foreign_keys`` cannot change inside a transaction, so it is set on the
    driver connection before Alembic begins. Before commit, ``PRAGMA
    foreign_key_check`` must report no violations, otherwise everything rolls back.
    The connection must not already be inside a transaction.
    """
    if connection.in_transaction():
        raise RuntimeError("migrations need a connection that is not already in a transaction")
    driver = connection.connection.driver_connection
    driver.execute("PRAGMA foreign_keys = OFF")
    try:
        # One explicit transaction owned here: Alembic sees it as external and does
        # not commit on its own, so the commit point is exactly the end of this block.
        with connection.begin():
            _configure(connection=connection)
            with context.begin_transaction():
                context.run_migrations()
            violations = connection.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise RuntimeError(f"migration left foreign key violations: {violations[:10]}")
    finally:
        if connection.in_transaction():
            connection.rollback()
        # Only effective outside a transaction, which is guaranteed at this point.
        driver.execute("PRAGMA foreign_keys = ON")
        if driver.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise RuntimeError("could not re-enable foreign keys after migration")


def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is not None:
        _run_on(connection)
        return
    engine = create_sqlite_engine(_database_path())
    try:
        with engine.connect() as owned:
            _run_on(owned)
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
