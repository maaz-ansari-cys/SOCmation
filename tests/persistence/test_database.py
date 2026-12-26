"""Database initialization, connection settings, transactions and the UTC column type."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from socmation.persistence.models import IngestionRun
from socmation.persistence.repositories import IngestionRunRepository
from socmation.persistence.types import UtcDateTime

T0 = datetime(2026, 12, 11, 8, 30, 0, 123456, tzinfo=timezone.utc)


def _start(session, **overrides):
    values = dict(
        source_system="csv", source_name="f.csv", source_path="/tmp/f.csv", mapping_version="csv-features/1",
        batch_size=10, started_at=T0,
    )
    values.update(overrides)
    return IngestionRunRepository(session).start(**values)


def test_database_file_is_created_with_wal_and_foreign_keys(db):
    assert db.path.exists()
    with db.engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA journal_mode").scalar() == "wal"
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert connection.exec_driver_sql("PRAGMA busy_timeout").scalar() == 5000


def test_write_commits_on_success(db):
    with db.write() as session:
        run_id = _start(session).id
    with db.read() as session:
        assert session.get(IngestionRun, run_id).status == "running"


def test_write_rolls_back_everything_on_error(db):
    with pytest.raises(RuntimeError):
        with db.write() as session:
            _start(session)
            _start(session, source_name="second.csv")
            raise RuntimeError("boom")
    with db.read() as session:
        assert session.execute(select(IngestionRun)).first() is None


def test_write_rolls_back_on_constraint_violation(db):
    with pytest.raises(Exception):
        with db.write() as session:
            _start(session)
            session.execute(text("INSERT INTO ingestion_runs (source_system, source_name, source_path, mapping_version, "
                                 "batch_size, status, started_at) VALUES ('csv','x','x','v',1,'bogus','t')"))
    with db.read() as session:
        assert session.execute(select(IngestionRun)).first() is None


def test_write_transactions_take_the_write_lock_immediately(db):
    statements = []

    def capture(conn, cursor, statement, *args):
        statements.append(statement)

    from sqlalchemy import event

    event.listen(db.engine, "before_cursor_execute", capture)
    try:
        with db.write() as session:
            _start(session)
        with db.read() as session:
            session.execute(select(IngestionRun)).all()
    finally:
        event.remove(db.engine, "before_cursor_execute", capture)
    begins = [s for s in statements if s.startswith("BEGIN")]
    assert begins == ["BEGIN IMMEDIATE", "BEGIN DEFERRED"]


def test_read_session_does_not_commit(db):
    with db.read() as session:
        _start(session)
        session.flush()
    with db.read() as session:
        assert session.execute(select(IngestionRun)).first() is None


# ----------------------------------------------------------------------------- UtcDateTime


def test_utc_datetime_round_trip_preserves_microseconds(db):
    with db.write() as session:
        run_id = _start(session, started_at=T0).id
    with db.read() as session:
        stored = session.get(IngestionRun, run_id).started_at
        raw = session.execute(text("SELECT started_at FROM ingestion_runs")).scalar()
    assert stored == T0 and stored.tzinfo is not None
    assert raw == "2026-12-11T08:30:00.123456+00:00"


def test_utc_datetime_converts_offsets_to_utc(db):
    local = datetime(2026, 12, 11, 14, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    with db.write() as session:
        run_id = _start(session, started_at=local).id
    with db.read() as session:
        raw = session.execute(text("SELECT started_at FROM ingestion_runs WHERE id = :i"), {"i": run_id}).scalar()
        assert session.get(IngestionRun, run_id).started_at == local
    assert raw == "2026-12-11T08:30:00.000000+00:00"


def test_utc_datetime_rejects_naive_values():
    with pytest.raises(ValueError):
        UtcDateTime().process_bind_param(datetime(2026, 1, 1), None)
    with pytest.raises(TypeError):
        UtcDateTime().process_bind_param("2026-01-01", None)


def test_utc_datetime_text_sorts_chronologically():
    early = UtcDateTime().process_bind_param(datetime(999, 1, 1, tzinfo=timezone.utc), None)
    late = UtcDateTime().process_bind_param(datetime(2026, 1, 1, tzinfo=timezone.utc), None)
    assert len(early) == len(late) == 32
    assert early < late
