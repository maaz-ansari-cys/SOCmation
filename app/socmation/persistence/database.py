"""SQLite engine, sessions and transactions.

* Every connection enables ``foreign_keys``, sets ``busy_timeout`` and uses WAL
  journaling (concurrent readers, one writer), as the design requires.
* pysqlite's implicit transaction handling is disabled and SQLAlchemy emits
  ``BEGIN`` itself (the SQLAlchemy-documented recipe). Write transactions use
  ``BEGIN IMMEDIATE`` so the write lock is taken before any read inside the
  transaction; a read-then-insert sequence cannot race another writer.
* ``Database.write()`` is atomic: it commits on success and rolls back
  everything on any exception.
* The schema is created only by Alembic migrations. ``require_current_schema``
  refuses to work on a database that is not at the latest revision.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

_BEGIN_OPTION = "socmation_begin"


class SchemaNotCurrentError(RuntimeError):
    """The database schema is missing or not at the latest migration revision."""


def sqlite_url(path: str | Path) -> URL:
    return URL.create("sqlite+pysqlite", database=str(Path(path)))


def create_sqlite_engine(path: str | Path, *, busy_timeout_ms: int = 5000) -> Engine:
    engine = create_engine(sqlite_url(path))
    timeout = int(busy_timeout_ms)

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection, _record):  # pragma: no cover - exercised through every test
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute(f"PRAGMA busy_timeout = {timeout}")
            cursor.execute("PRAGMA journal_mode = WAL")
        finally:
            cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(connection):
        mode = connection.get_execution_options().get(_BEGIN_OPTION, "DEFERRED")
        connection.exec_driver_sql(f"BEGIN {mode}")

    return engine


class Database:
    """Owns the engine and hands out read sessions and atomic write transactions."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000) -> None:
        self.path = Path(path)
        self.engine = create_sqlite_engine(self.path, busy_timeout_ms=busy_timeout_ms)
        self._read_sessions = sessionmaker(bind=self.engine, expire_on_commit=False)
        write_engine = self.engine.execution_options(**{_BEGIN_OPTION: "IMMEDIATE"})
        self._write_sessions = sessionmaker(bind=write_engine, expire_on_commit=False)

    @contextmanager
    def read(self) -> Iterator[Session]:
        """Session for queries. Nothing is committed; the transaction is rolled back on close."""
        with self._read_sessions() as session:
            yield session

    @contextmanager
    def write(self) -> Iterator[Session]:
        """Atomic write transaction: commit on success, full rollback on any exception."""
        with self._write_sessions.begin() as session:
            yield session

    def dispose(self) -> None:
        self.engine.dispose()

    def require_current_schema(self) -> None:
        from socmation.persistence.migrate import current_revision, head_revision

        current = current_revision(self.engine)
        head = head_revision()
        if current != head:
            raise SchemaNotCurrentError(
                f"database {self.path} is at schema revision {current!r}, expected {head!r}; "
                "run: python -m socmation.persistence.migrate upgrade"
            )
