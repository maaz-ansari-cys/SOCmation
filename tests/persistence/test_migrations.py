"""Schema and migration behaviour (task 6, decision D1)."""

from __future__ import annotations

import subprocess
import sys

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect

from socmation.persistence.database import Database, SchemaNotCurrentError
from socmation.persistence.migrate import current_revision, downgrade, head_revision, upgrade
from socmation.persistence.models import M1_TABLES, M2_TABLES, M3_TABLES, M4_TABLES, M5_TABLES, M6_TABLES, Base
from tests.conftest import PROJECT_ROOT

LATER_MILESTONE_TABLES = {
    "case_entities", "evidence", "timeline_events", "tasks", "comments",
}


def _tables(database: Database) -> set[str]:
    return set(inspect(database.engine).get_table_names())


ALL_TABLES = (
    set(M1_TABLES) | set(M2_TABLES) | set(M3_TABLES) | set(M4_TABLES) | set(M5_TABLES) | set(M6_TABLES)
    | {"alembic_version"}
)


def test_head_is_m6_connectors():
    assert head_revision() == "0007_m6_connectors"


def test_upgrade_creates_exactly_the_m1_to_m6_tables(db):
    assert _tables(db) == ALL_TABLES
    assert current_revision(db.engine) == head_revision()


def test_0004_downgrade_removes_only_m3_tables_and_keeps_alert_data(tmp_path):
    from tests.m3support import insert, wazuh_alert
    from socmation.processing.correlation_service import AlertCorrelationService
    from socmation.config.settings import CorrelationConfig

    database = Database(tmp_path / "m3.db")
    try:
        upgrade(database.engine)
        insert(database, wazuh_alert("a", seconds=1), wazuh_alert("b", seconds=2))
        AlertCorrelationService(database, CorrelationConfig()).process_pending()
        with database.engine.connect() as connection:
            before = connection.exec_driver_sql("SELECT alert_uid, raw_record FROM alerts ORDER BY alert_uid").all()
        downgrade(database.engine, "0003_m2_assessment")
        assert _tables(database) == set(M1_TABLES) | set(M2_TABLES) | {"alembic_version"}
        with database.engine.connect() as connection:
            after = connection.exec_driver_sql(
                "SELECT alert_uid, raw_record, fingerprint, is_duplicate_of, occurrence_count, group_id FROM alerts ORDER BY alert_uid"
            ).all()
            triggers = connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'").all()
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert [tuple(r[:2]) for r in after] == [tuple(r) for r in before]
        assert all(tuple(r[2:]) == (None, None, 1, None) for r in after) and triggers == []
        assert {c["name"] for c in inspect(database.engine).get_check_constraints("alerts")} == {
            "ck_alerts_raw_format", "ck_alerts_occurrence_count_positive",
        }
        upgrade(database.engine)
        assert _tables(database) == ALL_TABLES
    finally:
        database.dispose()


def test_0004_alert_rebuild_keeps_constraints_and_adds_group_foreign_key(db):
    inspector = inspect(db.engine)
    assert {c["name"] for c in inspector.get_check_constraints("alerts")} == {
        "ck_alerts_raw_format", "ck_alerts_occurrence_count_positive",
    }
    foreign = {fk["name"]: fk["referred_table"] for fk in inspector.get_foreign_keys("alerts")}
    assert foreign == {
        "fk_alerts_group_id_alert_groups": "alert_groups",
        "fk_alerts_ingestion_run_id_ingestion_runs": "ingestion_runs",
        "fk_alerts_is_duplicate_of_alerts": "alerts",
    }
    assert {i["name"] for i in inspector.get_indexes("alerts")} == {
        "ix_alerts_fingerprint", "ix_alerts_group_id", "ix_alerts_ingestion_run_id",
    }
    with db.engine.connect() as connection:
        triggers = {r[0] for r in connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert {t for t in triggers if t.startswith("trg_alerts_")} == {"trg_alerts_immutable_fields", "trg_alerts_no_delete"}


def test_0005_append_only_triggers_and_partial_index(db):
    with db.engine.connect() as connection:
        triggers = {r[0] for r in connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
        index_sql = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'uq_cases_one_active_per_key'"
        ).scalar_one()
    expected = {f"trg_{t}_no_update" for t in ("audit_events", "case_transitions", "case_events", "case_evaluations")}
    expected |= {f"trg_{t}_no_delete" for t in (
        "audit_events", "case_transitions", "case_events", "case_evaluations", "users", "cases", "case_alerts", "case_groups",
    )}
    assert expected <= triggers
    assert "UNIQUE" in index_sql and "status IN ('new', 'open', 'investigating', 'escalated')" in index_sql


def test_0006_append_only_and_no_delete_triggers(db):
    with db.engine.connect() as connection:
        triggers = {r[0] for r in connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    expected = {f"trg_{t}_no_update" for t in ("case_evidence", "playbook_runs", "action_runs")}
    expected |= {f"trg_{t}_no_delete" for t in M5_TABLES}
    assert expected <= triggers


def test_0007_downgrade_removes_only_m6_tables(db):
    downgrade(db.engine, "0006_m5_workflow")
    assert _tables(db) == ALL_TABLES - set(M6_TABLES)
    with db.engine.connect() as connection:
        triggers = {r[0] for r in connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert not any(t.startswith(tuple(f"trg_{m}_" for m in M6_TABLES)) for t in triggers)
    assert "trg_approval_requests_final" in triggers
    upgrade(db.engine)
    assert _tables(db) == ALL_TABLES


def test_0006_downgrade_removes_only_m5_tables(db):
    downgrade(db.engine, "0005_m4_cases")
    assert _tables(db) == ALL_TABLES - set(M5_TABLES) - set(M6_TABLES)
    with db.engine.connect() as connection:
        triggers = {r[0] for r in connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert not any(t.startswith(tuple(f"trg_{m}_" for m in M5_TABLES)) for t in triggers)
    upgrade(db.engine)
    assert _tables(db) == ALL_TABLES


def test_0005_downgrade_removes_only_m4_tables(db):
    downgrade(db.engine, "0004_m3_correlation")
    assert _tables(db) == set(M1_TABLES) | set(M2_TABLES) | set(M3_TABLES) | {"alembic_version"}
    with db.engine.connect() as connection:
        triggers = {r[0] for r in connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert triggers == {"trg_alerts_immutable_fields", "trg_alerts_no_delete"}
    upgrade(db.engine)
    assert _tables(db) == ALL_TABLES


def test_m1_revision_has_only_m1_tables(tmp_path):
    database = Database(tmp_path / "m1.db")
    try:
        upgrade(database.engine, "0002_m1_closeout")
        assert _tables(database) == set(M1_TABLES) | {"alembic_version"}
    finally:
        database.dispose()


def test_0003_downgrade_removes_only_m2_tables(db):
    downgrade(db.engine, "0003_m2_assessment")
    downgrade(db.engine, "0002_m1_closeout")
    assert _tables(db) == set(M1_TABLES) | {"alembic_version"}
    upgrade(db.engine)
    assert _tables(db) == ALL_TABLES


def test_m2_constraints_exist(db):
    inspector = inspect(db.engine)
    uniques = {tuple(u["column_names"]) for u in inspector.get_unique_constraints("alert_assessments")}
    assert ("alert_uid", "model_set_id", "priority_config_version") in uniques
    checks = {c["name"] for c in inspector.get_check_constraints("alert_assessments")}
    assert {
        "ck_alert_assessments_scoring_status", "ck_alert_assessments_priority", "ck_alert_assessments_coverage_range",
        "ck_alert_assessments_spread_range", "ck_alert_assessments_status_fields",
    } <= checks
    prediction_checks = {c["name"] for c in inspector.get_check_constraints("ml_predictions")}
    assert {"ck_ml_predictions_probability_range", "ck_ml_predictions_decision_values"} <= prediction_checks
    assert {fk["referred_table"] for fk in inspector.get_foreign_keys("ml_predictions")} == {"alert_assessments", "alerts"}
    for table in M2_TABLES:
        columns = {c["name"] for c in inspector.get_columns(table)}
        assert columns.isdisjoint({"scenario", "duplicate_group_id", "original_label", "target"})


def test_no_later_milestone_tables_exist(db):
    assert _tables(db) & LATER_MILESTONE_TABLES == set()


def test_migration_matches_orm_models(db):
    with db.engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        differences = compare_metadata(context, Base.metadata)
    assert differences == []


def test_constraints_and_indexes_exist(db):
    inspector = inspect(db.engine)
    alert_uniques = {tuple(u["column_names"]) for u in inspector.get_unique_constraints("alerts")}
    assert ("source_index", "source_doc_id") in alert_uniques
    rejection_uniques = {tuple(u["column_names"]) for u in inspector.get_unique_constraints("ingestion_rejections")}
    assert ("source_index", "row_number") in rejection_uniques
    run_checks = {c["name"] for c in inspector.get_check_constraints("ingestion_runs")}
    assert "ck_ingestion_runs_row_accounting" in run_checks
    assert {fk["referred_table"] for fk in inspector.get_foreign_keys("alert_dataset_labels")} == {"alerts"}
    alert_columns = {c["name"] for c in inspector.get_columns("alerts")}
    assert {"raw_record", "raw_format", "mapping_version", "ingestion_run_id"} <= alert_columns
    assert alert_columns.isdisjoint({"scenario", "duplicate_group_id", "original_label", "target"})


def test_upgrade_is_idempotent(db):
    upgrade(db.engine)
    assert current_revision(db.engine) == head_revision()


def test_downgrade_to_base_and_upgrade_again(db):
    downgrade(db.engine, "base")
    assert _tables(db) == {"alembic_version"}
    assert current_revision(db.engine) is None
    upgrade(db.engine)
    assert _tables(db) == ALL_TABLES


EXPECTED_RUN_CHECKS = {
    "ck_ingestion_runs_status",
    "ck_ingestion_runs_row_accounting",
    "ck_ingestion_runs_non_negative_counts",
}


def _seed_at_0001(database: Database) -> None:
    """Data written by the M1 baseline schema, before 0002 existed."""
    with database.engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO ingestion_runs (id, source_system, source_name, source_path, source_sha256, source_index, "
            "mapping_version, batch_size, status, rows_read, rows_accepted, rows_replayed, rows_rejected, started_at, "
            "finished_at) VALUES "
            "(1, 'csv', 'a.csv', '/a.csv', 'aa', 'csv:aa', 'csv-features/1', 10, 'completed', 2, 1, 0, 1, "
            "'2026-12-01T10:00:00.000000+00:00', '2026-12-01T10:05:00.000000+00:00'), "
            "(2, 'csv', 'a.csv', '/a.csv', 'aa', 'csv:aa', 'csv-features/1', 10, 'running', 0, 0, 0, 0, "
            "'2026-12-02T10:00:00.000000+00:00', NULL)"
        )
        connection.exec_driver_sql(
            "INSERT INTO alerts (alert_uid, source_system, source_index, source_doc_id, ingested_at, ingestion_run_id, "
            "mapping_version, raw_record, raw_format) VALUES "
            "('u1', 'csv', 'csv:aa', '1', '2026-12-01T10:01:00.000000+00:00', 1, 'csv-features/1', 'raw,row', 'csv_row')"
        )
        connection.exec_driver_sql(
            "INSERT INTO ingestion_rejections (ingestion_run_id, source_index, row_number, raw_record, reason, created_at) "
            "VALUES (1, 'csv:aa', 2, 'bad', 'empty row', '2026-12-01T10:01:00.000000+00:00')"
        )


def test_0002_upgrade_preserves_existing_data_and_constraints(tmp_path):
    database = Database(tmp_path / "old.db")
    try:
        upgrade(database.engine, "0001_m1_baseline")
        _seed_at_0001(database)
        upgrade(database.engine, "0002_m1_closeout")
        assert current_revision(database.engine) == "0002_m1_closeout"
        with database.engine.connect() as connection:
            runs = connection.exec_driver_sql(
                "SELECT id, status, rows_read, rows_accepted, rows_rejected, source_format, last_activity_at "
                "FROM ingestion_runs ORDER BY id"
            ).all()
            alert = connection.exec_driver_sql("SELECT alert_uid, ingestion_run_id, raw_record FROM alerts").one()
            rejection = connection.exec_driver_sql("SELECT ingestion_run_id, raw_record FROM ingestion_rejections").one()
            assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert runs == [
            (1, "completed", 2, 1, 1, None, "2026-12-01T10:05:00.000000+00:00"),
            (2, "running", 0, 0, 0, None, "2026-12-02T10:00:00.000000+00:00"),
        ]
        assert tuple(alert) == ("u1", 1, "raw,row") and tuple(rejection) == (1, "bad")

        inspector = inspect(database.engine)
        assert {c["name"] for c in inspector.get_check_constraints("ingestion_runs")} == EXPECTED_RUN_CHECKS
        assert {i["name"] for i in inspector.get_indexes("ingestion_runs")} == {"ix_ingestion_runs_source_index"}
        with pytest.raises(Exception):
            with database.engine.begin() as connection:
                connection.exec_driver_sql("UPDATE ingestion_runs SET rows_read = 99 WHERE id = 1")
        with database.engine.begin() as connection:
            connection.exec_driver_sql("UPDATE ingestion_runs SET status = 'abandoned' WHERE id = 2")
        with pytest.raises(Exception):
            with database.engine.begin() as connection:
                connection.exec_driver_sql("UPDATE ingestion_runs SET status = 'bogus' WHERE id = 2")
    finally:
        database.dispose()


def test_0002_downgrade_converts_abandoned_runs_to_failed(tmp_path):
    database = Database(tmp_path / "down.db")
    try:
        upgrade(database.engine, "0001_m1_baseline")
        _seed_at_0001(database)
        upgrade(database.engine, "0002_m1_closeout")
        with database.engine.begin() as connection:
            connection.exec_driver_sql("UPDATE ingestion_runs SET status = 'abandoned', error = 'gone' WHERE id = 2")
        downgrade(database.engine, "0001_m1_baseline")
        with database.engine.connect() as connection:
            row = connection.exec_driver_sql("SELECT status, error FROM ingestion_runs WHERE id = 2").one()
            columns = {r[1] for r in connection.exec_driver_sql("PRAGMA table_info(ingestion_runs)")}
            assert connection.exec_driver_sql("SELECT COUNT(*) FROM alerts").scalar() == 1
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert tuple(row) == ("failed", "abandoned (status converted by downgrade): gone")
        assert "last_activity_at" not in columns and "source_format" not in columns
        assert {c["name"] for c in inspect(database.engine).get_check_constraints("ingestion_runs")} == EXPECTED_RUN_CHECKS
        upgrade(database.engine)
        assert current_revision(database.engine) == head_revision()
    finally:
        database.dispose()


def test_foreign_keys_are_on_for_application_connections_after_migration(db):
    with db.read() as session:
        assert session.connection().exec_driver_sql("PRAGMA foreign_keys").scalar() == 1


def test_unmigrated_database_is_refused(tmp_path):
    database = Database(tmp_path / "empty.db")
    try:
        with pytest.raises(SchemaNotCurrentError):
            database.require_current_schema()
    finally:
        database.dispose()


def test_migrated_database_passes_schema_check(db):
    db.require_current_schema()


def test_migrate_cli_upgrade_and_current(tmp_path):
    target = tmp_path / "nested" / "cli.db"
    run = [sys.executable, "-m", "socmation.persistence.migrate"]
    upgraded = subprocess.run(run + ["upgrade", "--database", str(target)], capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert upgraded.returncode == 0, upgraded.stdout + upgraded.stderr
    assert "current   0007_m6_connectors" in upgraded.stdout
    current = subprocess.run(run + ["current", "--database", str(target)], capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert current.returncode == 0
    missing = subprocess.run(run + ["current", "--database", str(tmp_path / "absent.db")], capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert missing.returncode == 1
    assert not (tmp_path / "absent.db").exists()
