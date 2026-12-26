"""Repository operations, constraints and append-only behaviour."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from socmation.ingestion.normalizer import normalize_csv_row, normalize_wazuh
from socmation.ingestion.records import RAW_FORMAT_CSV, RAW_FORMAT_JSON, NormalizedRecord, RawRecord
from socmation.persistence.models import AlertDatasetLabels, AlertNormalizationIssue
from socmation.persistence.repositories import (
    AlertRepository,
    DatasetLabelRepository,
    IngestionRunRepository,
    RejectionInput,
    RejectionRepository,
)
from tests.dbsupport import FEATURES, LABELS, ROW_A, row_text, wazuh_text

NOW = datetime(2026, 12, 11, 9, 0, tzinfo=timezone.utc)
INDEX = "csv:" + "a" * 64


def _csv_record(doc_id: str, overrides: dict | None = None, labels: dict | None = None) -> NormalizedRecord:
    header = list(FEATURES) + (list(LABELS) if labels is not None else [])
    row = dict(ROW_A, **(overrides or {}))
    values = [row.get(c, "") for c in FEATURES] + ([labels.get(c, "") for c in LABELS] if labels is not None else [])
    raw = RawRecord("csv", INDEX, doc_id, row_text(values), RAW_FORMAT_CSV)
    return normalize_csv_row(raw, header, values)


def _run(session) -> int:
    return IngestionRunRepository(session).start(
        source_system="csv", source_name="f.csv", source_path="/f.csv", mapping_version="csv-features/1",
        batch_size=100, started_at=NOW, source_sha256="a" * 64, source_index=INDEX,
    ).id


def test_add_and_read_alert_round_trip(db):
    record = _csv_record("1")
    with db.write() as session:
        run_id = _run(session)
        (uid,) = AlertRepository(session).add_many([record], ingested_at=NOW, ingestion_run_id=run_id)
    with db.read() as session:
        repo = AlertRepository(session)
        alert = repo.get(uid)
        assert repo.get_by_source(INDEX, "1").alert_uid == uid
        assert repo.count() == 1 and repo.count(INDEX) == 1 and repo.count("csv:other") == 0
    assert alert.raw_record == record.alert.raw_record
    assert alert.raw_format == "csv_row"
    assert (alert.source_system, alert.source_index, alert.source_doc_id) == ("csv", INDEX, "1")
    assert alert.rule_id == "31101" and alert.rule_level == 5
    assert alert.rule_groups_json == '["web", "accesslog", "attack"]'
    assert alert.rule_description == "Web server 400 error code."
    assert alert.ingested_at == NOW and alert.ingestion_run_id == run_id
    assert alert.mapping_version == "csv-features/1"
    assert alert.occurrence_count == 1 and alert.fingerprint is None and alert.group_id is None


def test_wazuh_alert_round_trip_keeps_provenance_and_timestamp(db):
    raw = RawRecord("wazuh", "wazuh-alerts-4.x-2026.12.10", "AbC123", wazuh_text(indent=2), RAW_FORMAT_JSON)
    record = NormalizedRecord(normalize_wazuh(raw))
    with db.write() as session:
        (uid,) = AlertRepository(session).add_many([record], ingested_at=NOW, ingestion_run_id=None)
    with db.read() as session:
        alert = AlertRepository(session).get(uid)
    assert alert.raw_record == raw.raw_record
    assert alert.wazuh_alert_id == "1702203330.123456"
    assert alert.event_timestamp == datetime(2026, 12, 10, 10, 15, 30, 123000, tzinfo=timezone.utc)
    assert (alert.source_index, alert.source_doc_id) == ("wazuh-alerts-4.x-2026.12.10", "AbC123")
    assert alert.mitre_ids_json == '["T1190"]'


def test_duplicate_source_identity_is_refused_by_the_database(db):
    with db.write() as session:
        AlertRepository(session).add_many([_csv_record("1")], ingested_at=NOW, ingestion_run_id=None)
    with pytest.raises(IntegrityError):
        with db.write() as session:
            AlertRepository(session).add_many([_csv_record("1")], ingested_at=NOW, ingestion_run_id=None)
    with db.read() as session:
        assert AlertRepository(session).count() == 1


def test_existing_doc_ids_handles_large_lists(db):
    records = [_csv_record(str(n)) for n in range(1, 2001)]
    with db.write() as session:
        AlertRepository(session).add_many(records, ingested_at=NOW, ingestion_run_id=None)
    with db.read() as session:
        found = AlertRepository(session).existing_doc_ids(INDEX, [str(n) for n in range(1500, 2501)])
    assert found == {str(n) for n in range(1500, 2001)}


def test_normalization_issues_are_persisted_and_linked(db):
    record = _csv_record("7", {"rule_level": "high", "rule_groups": "['web']"})
    with db.write() as session:
        (uid,) = AlertRepository(session).add_many([record], ingested_at=NOW, ingestion_run_id=None)
    with db.read() as session:
        repo = AlertRepository(session)
        issues = repo.issues_for(uid)
        assert repo.has_scoring_issues(uid)
    assert [(i.field, i.source_field, i.code, i.source_value, i.affects_scoring) for i in issues] == [
        ("rule_level", "rule_level", "invalid_integer", "high", True),
        ("rule_groups_json", "rule_groups", "invalid_json_array", "['web']", True),
    ]


def test_alert_without_issues_has_no_scoring_issues(db):
    with db.write() as session:
        (uid,) = AlertRepository(session).add_many([_csv_record("1")], ingested_at=NOW, ingestion_run_id=None)
    with db.read() as session:
        assert not AlertRepository(session).has_scoring_issues(uid)
        assert AlertRepository(session).issues_for(uid) == []


def test_dataset_labels_are_stored_separately(db):
    record = _csv_record("1", labels={"scenario": "fox", "duplicate_group_id": "8d7e", "original_label": "false_positive", "target": "0"})
    with db.write() as session:
        (uid,) = AlertRepository(session).add_many([record], ingested_at=NOW, ingestion_run_id=None)
    with db.read() as session:
        labels = DatasetLabelRepository(session).get(uid)
        alert = AlertRepository(session).get(uid)
    assert (labels.scenario, labels.duplicate_group_id, labels.original_label, labels.target) == ("fox", "8d7e", "false_positive", "0")
    for name in LABELS:
        assert not hasattr(alert, name)


def test_no_label_row_when_source_has_no_label_columns(db):
    with db.write() as session:
        AlertRepository(session).add_many([_csv_record("1")], ingested_at=NOW, ingestion_run_id=None)
    with db.read() as session:
        assert DatasetLabelRepository(session).count() == 0


def test_foreign_keys_are_enforced(db):
    with pytest.raises(IntegrityError):
        with db.write() as session:
            session.add(AlertNormalizationIssue(alert_uid="missing", field="f", source_field="f", code="c", message="m", affects_scoring=True))
    with pytest.raises(IntegrityError):
        with db.write() as session:
            session.add(AlertDatasetLabels(alert_uid="missing", target="1"))
    with pytest.raises(IntegrityError):
        with db.write() as session:
            AlertRepository(session).add_many([_csv_record("1")], ingested_at=NOW, ingestion_run_id=999)


def test_run_lifecycle_and_counts(db):
    with db.write() as session:
        run_id = _run(session)
    with db.write() as session:
        runs = IngestionRunRepository(session)
        runs.set_header(run_id, "a,b", ["a", "b"], at=NOW)
        runs.add_counts(run_id, accepted=3, replayed=2, rejected=1, at=NOW)
        runs.add_counts(run_id, accepted=1, replayed=0, rejected=0, at=NOW)
        runs.finish(run_id, status="completed", finished_at=NOW)
    with db.read() as session:
        run = IngestionRunRepository(session).get(run_id)
    assert (run.rows_read, run.rows_accepted, run.rows_replayed, run.rows_rejected) == (7, 4, 2, 1)
    assert run.status == "completed" and run.finished_at == NOW
    assert run.header_text == "a,b" and run.header_json == '["a", "b"]'


def test_finished_run_cannot_be_finished_again(db):
    with db.write() as session:
        run_id = _run(session)
        IngestionRunRepository(session).finish(run_id, status="failed", finished_at=NOW, error="first")
    with db.write() as session:
        IngestionRunRepository(session).finish(run_id, status="completed", finished_at=NOW)
    with db.read() as session:
        run = IngestionRunRepository(session).get(run_id)
    assert run.status == "failed" and run.error == "first"
    with db.write() as session:
        with pytest.raises(ValueError):
            IngestionRunRepository(session).finish(run_id, status="running", finished_at=NOW)


def test_row_accounting_constraint_is_enforced_by_the_database(db):
    with db.write() as session:
        run_id = _run(session)
    with pytest.raises(IntegrityError):
        with db.write() as session:
            session.execute(text("UPDATE ingestion_runs SET rows_read = 5 WHERE id = :i"), {"i": run_id})


def _run_row(session, run_id):
    run = IngestionRunRepository(session).get(run_id)
    return {c: getattr(run, c) for c in run.__table__.columns.keys()}


def test_abandon_changes_only_status_finished_at_and_error(db):
    later = NOW.replace(hour=10)
    with db.write() as session:
        stale = _run(session)
        runs = IngestionRunRepository(session)
        runs.add_counts(stale, accepted=3, replayed=1, rejected=1, at=NOW)
        current = _run(session)
    with db.read() as session:
        before = _run_row(session, stale)
    with db.write() as session:
        abandoned, active = IngestionRunRepository(session).abandon_stale_runs(
            INDEX, inactive_since=later, now=later, detected_by_run_id=current
        )
    with db.read() as session:
        after = _run_row(session, stale)
        assert IngestionRunRepository(session).get(current).status == "running"
    assert (abandoned, active) == ([stale], [])
    changed = {k for k in before if before[k] != after[k]}
    assert changed == {"status", "finished_at", "error"}
    assert after["status"] == "abandoned" and after["finished_at"] == later
    assert f"detected by run {current}" in after["error"] and NOW.isoformat() in after["error"]


def test_recent_running_run_is_reported_active_not_abandoned(db):
    with db.write() as session:
        recent = _run(session)
        current = _run(session)
    with db.write() as session:
        abandoned, active = IngestionRunRepository(session).abandon_stale_runs(
            INDEX, inactive_since=NOW, now=NOW, detected_by_run_id=current
        )
    assert (abandoned, active) == ([], [recent])


def test_abandoned_run_cannot_later_be_finished(db):
    with db.write() as session:
        stale = _run(session)
        current = _run(session)
        IngestionRunRepository(session).abandon_stale_runs(
            INDEX, inactive_since=NOW.replace(hour=12), now=NOW, detected_by_run_id=current
        )
        IngestionRunRepository(session).finish(stale, status="completed", finished_at=NOW)
    with db.read() as session:
        assert IngestionRunRepository(session).get(stale).status == "abandoned"


def test_rejections_are_unique_per_source_row(db):
    with db.write() as session:
        run_id = _run(session)
        repo = RejectionRepository(session)
        repo.add_many([RejectionInput(4, "x,y", None, "row has 2 fields")], source_index=INDEX, ingestion_run_id=run_id, created_at=NOW)
    with db.read() as session:
        repo = RejectionRepository(session)
        assert repo.existing_row_numbers(INDEX, [3, 4, 5]) == {4}
        (stored,) = repo.list_for_run(run_id)
        assert repo.list_for_source(INDEX)[0].id == stored.id
    assert (stored.row_number, stored.raw_record, stored.reason) == (4, "x,y", "row has 2 fields")
    with pytest.raises(IntegrityError):
        with db.write() as session:
            RejectionRepository(session).add_many([RejectionInput(4, "x,y", None, "again")], source_index=INDEX, ingestion_run_id=run_id, created_at=NOW)


def test_repositories_offer_no_update_or_delete_for_evidence():
    for repository in (AlertRepository, RejectionRepository, DatasetLabelRepository):
        names = {n for n in dir(repository) if not n.startswith("_")}
        assert not {n for n in names if n.startswith(("update", "delete", "remove", "set_"))}
