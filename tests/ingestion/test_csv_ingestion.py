"""End-to-end CSV ingestion: accounting, replay, recovery, rejections, provenance and label isolation."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, inspect, select

from socmation.ingestion import csv_ingest
from socmation.ingestion.csv_ingest import CsvIngestionService, IngestionRunFailed
from socmation.persistence.models import Alert, AlertDatasetLabels, AlertNormalizationIssue
from socmation.persistence.repositories import (
    AlertRepository,
    DatasetLabelRepository,
    IngestionRunRepository,
    RejectionRepository,
)
from tests.conftest import PROJECT_ROOT
from tests.dbsupport import FEATURES, LABELS, ROW_A, ROW_B, build_csv, content_sha256, row_text, rows_from_dicts, write_text

HEADER = list(LABELS) + list(FEATURES) + ["notes"]


def _row(base: dict, n: int, **overrides) -> dict:
    return dict(base, scenario="fox", duplicate_group_id=f"g{n % 3}", original_label="false_positive", target="0", notes=f"row {n}", **overrides)


def _dataset(count: int) -> list[dict]:
    return [_row(ROW_A if n % 2 else ROW_B, n) for n in range(1, count + 1)]


def _write(tmp_path, dicts, header=HEADER, name="alerts.csv", **kwargs):
    text = build_csv(header, rows_from_dicts(header, dicts), **kwargs)
    return write_text(tmp_path / name, text), text


class FixedClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now


def _totals(db, source_index):
    with db.read() as session:
        alerts = AlertRepository(session).count(source_index)
        rejections = len(RejectionRepository(session).list_for_source(source_index))
        runs = IngestionRunRepository(session).list_for_source(source_index)
    return alerts, rejections, runs


# ----------------------------------------------------------------------------- basic ingestion (4.1, 4.3, 6.x)


def test_ingest_stores_every_row_with_exact_raw_text_and_provenance(db, tmp_path):
    dicts = _dataset(5)
    path, text = _write(tmp_path, dicts)
    clock = FixedClock()
    summary = CsvIngestionService(db, batch_size=2, clock=clock).ingest(path)

    sha = content_sha256(text)
    assert summary.status == "completed" and summary.error is None
    assert (summary.rows_read, summary.rows_accepted, summary.rows_replayed, summary.rows_rejected) == (5, 5, 0, 0)
    assert summary.source_sha256 == sha and summary.source_index == f"csv:{sha}"

    with db.read() as session:
        alerts = AlertRepository(session).list_by_source(f"csv:{sha}")
        run = IngestionRunRepository(session).get(summary.run_id)
    assert [a.source_doc_id for a in alerts] == ["1", "2", "3", "4", "5"]
    for alert, row in zip(alerts, dicts):
        assert alert.raw_record == row_text([row.get(c, "") for c in HEADER])
        assert alert.raw_format == "csv_row" and alert.source_system == "csv"
        assert alert.ingestion_run_id == summary.run_id
        assert alert.mapping_version == "csv-features/1"
        assert alert.event_timestamp is None
        assert alert.ingested_at.tzinfo is not None
    assert run.header_text == row_text(HEADER)
    assert run.source_name == "alerts.csv" and run.batch_size == 2
    assert run.started_at < run.finished_at


def test_raw_text_of_complex_rows_round_trips_through_the_database(db, tmp_path):
    header = list(FEATURES) + ["notes"]
    lines = [
        row_text(header),
        '5,31101,"[""web"", ""accesslog"", ""attack""]",web-accesslog,"Web, server ""400""",GET,"multi\r\nline note"',
        '3,52507,"[""clamd""]",freshclam,ClamAV database update,,  spaced  ',
        "3,52507,\"[\"\"clamd\"\"]\",freshclam,K\u00f6ln \U0001F600,,",
    ]
    text = "\r\n".join(lines) + "\r\n"
    path = write_text(tmp_path / "complex.csv", text)
    summary = CsvIngestionService(db).ingest(path)
    with db.read() as session:
        stored = [a.raw_record for a in AlertRepository(session).list_by_source(summary.source_index)]
    assert stored == lines[1:]


def test_gzip_input_is_ingested(db, tmp_path):
    header = list(FEATURES)
    text = build_csv(header, rows_from_dicts(header, [ROW_A, ROW_B]))
    path = write_text(tmp_path / "split.csv.gz", text, gz=True)
    summary = CsvIngestionService(db).ingest(path)
    assert summary.status == "completed" and summary.rows_accepted == 2
    assert summary.source_sha256 == content_sha256(text)


# ----------------------------------------------------------------------------- malformed and missing values


def test_malformed_required_feature_is_stored_with_structured_issue(db, tmp_path):
    dicts = [_row(ROW_A, 1), _row(ROW_A, 2, rule_level="high"), _row(ROW_B, 3, rule_id="5250.7", rule_groups="['clamd']")]
    path, _ = _write(tmp_path, dicts)
    summary = CsvIngestionService(db).ingest(path)
    assert (summary.rows_accepted, summary.rows_rejected) == (3, 0)

    with db.read() as session:
        repo = AlertRepository(session)
        clean, bad_level, bad_two = repo.list_by_source(summary.source_index)
        assert repo.issues_for(clean.alert_uid) == [] and not repo.has_scoring_issues(clean.alert_uid)
        level_issues = repo.issues_for(bad_level.alert_uid)
        two_issues = repo.issues_for(bad_two.alert_uid)
        assert repo.has_scoring_issues(bad_level.alert_uid) and repo.has_scoring_issues(bad_two.alert_uid)
    assert bad_level.rule_level is None
    assert [(i.field, i.code, i.source_value, i.affects_scoring) for i in level_issues] == [
        ("rule_level", "invalid_integer", "high", True)
    ]
    assert "high" in bad_level.raw_record
    assert {(i.field, i.source_value) for i in two_issues} == {("rule_id", "5250.7"), ("rule_groups_json", "['clamd']")}
    assert bad_two.rule_id is None and bad_two.rule_groups_json is None


def test_empty_cells_are_missing_values_without_issues(db, tmp_path):
    path, _ = _write(tmp_path, [_row({name: "" for name in FEATURES}, 1)])
    summary = CsvIngestionService(db).ingest(path)
    with db.read() as session:
        (alert,) = AlertRepository(session).list_by_source(summary.source_index)
        assert AlertRepository(session).issues_for(alert.alert_uid) == []
    assert (alert.rule_level, alert.rule_id, alert.rule_groups_json, alert.decoder, alert.rule_description, alert.protocol) == (None,) * 6


def test_structurally_bad_rows_are_rejected_and_others_continue(db, tmp_path):
    header = list(FEATURES)
    lines = [
        row_text(header),
        row_text([ROW_A[c] for c in header]),
        "5,31101,web",                        # short: missing decoder, event_name, protocol
        row_text([ROW_B[c] for c in header] + ["extra"]),
        "",                                   # blank line
        '5,31101,"bad"x,web-accesslog,e,GET',  # CSV parse error
        row_text([ROW_B[c] for c in header]),
    ]
    path = write_text(tmp_path / "mixed.csv", "\n".join(lines) + "\n")
    summary = CsvIngestionService(db, batch_size=2).ingest(path)
    assert summary.status == "completed"
    assert (summary.rows_read, summary.rows_accepted, summary.rows_rejected) == (6, 2, 4)

    with db.read() as session:
        rejections = RejectionRepository(session).list_for_run(summary.run_id)
        accepted = [a.source_doc_id for a in AlertRepository(session).list_by_source(summary.source_index)]
    assert accepted == ["1", "6"]
    by_row = {r.row_number: r for r in rejections}
    assert set(by_row) == {2, 3, 4, 5}
    assert by_row[2].raw_record == "5,31101,web"
    assert by_row[2].field == "decoder,event_name,protocol" and "missing required columns" in by_row[2].reason
    assert "7 fields" in by_row[3].reason and by_row[3].field is None
    assert by_row[4].reason == "empty row" and by_row[4].raw_record == ""
    assert by_row[5].reason.startswith("CSV parse error") and by_row[5].raw_record == lines[5]


def test_header_missing_required_column_fails_run_without_rows(db, tmp_path):
    header = [c for c in FEATURES if c != "protocol"]
    path = write_text(tmp_path / "nohdr.csv", build_csv(header, rows_from_dicts(header, [ROW_A, ROW_B])))
    summary = CsvIngestionService(db).ingest(path)
    assert summary.status == "failed" and "['protocol']" in summary.error
    assert (summary.rows_read, summary.rows_accepted, summary.rows_rejected) == (0, 0, 0)
    alerts, rejections, runs = _totals(db, summary.source_index)
    assert (alerts, rejections) == (0, 0) and runs[0].finished_at is not None


@pytest.mark.parametrize(
    "content, message",
    [(b"", "empty"), ("a,b\nK\u00f6ln,1\n".encode("latin-1"), "UTF-8"), (b"rule_id,rule_id\n1,2\n", "duplicate")],
)
def test_file_level_problems_fail_the_run(db, tmp_path, content, message):
    path = tmp_path / "bad.csv"
    path.write_bytes(content)
    summary = CsvIngestionService(db).ingest(path)
    assert summary.status == "failed" and message in summary.error
    assert summary.rows_read == 0


def test_unreadable_file_is_recorded_as_failed_run(db, tmp_path):
    summary = CsvIngestionService(db).ingest(tmp_path / "absent.csv")
    assert summary.status == "failed" and "cannot read" in summary.error
    assert summary.source_sha256 is None and summary.source_index is None
    with db.read() as session:
        assert IngestionRunRepository(session).get(summary.run_id).status == "failed"


def test_file_changed_during_ingestion_is_detected(db, tmp_path, monkeypatch):
    path, _ = _write(tmp_path, _dataset(3))
    original = csv_ingest.inspect_csv_file

    def stale_inspection(p):
        info = original(p)
        return type(info)(info.path, info.name, "0" * 64, info.content_bytes, info.compressed)

    monkeypatch.setattr(csv_ingest, "inspect_csv_file", stale_inspection)
    summary = CsvIngestionService(db).ingest(path)
    assert summary.status == "failed" and "changed during ingestion" in summary.error


# ----------------------------------------------------------------------------- replay and accounting


def test_reingesting_identical_file_creates_no_duplicates(db, tmp_path):
    dicts = _dataset(7)
    dicts[3] = {"notes": "short"}  # becomes a rejected row
    header = HEADER
    lines = [row_text(header)] + [row_text([d.get(c, "") for c in header]) if "rule_id" in d else "short-row" for d in dicts]
    path = write_text(tmp_path / "replay.csv", "\n".join(lines) + "\n")
    service = CsvIngestionService(db, batch_size=3)

    first = service.ingest(path)
    second = service.ingest(path)
    third = service.ingest(path)
    assert (first.rows_read, first.rows_accepted, first.rows_replayed, first.rows_rejected) == (7, 6, 0, 1)
    for later in (second, third):
        assert later.status == "completed"
        assert (later.rows_read, later.rows_accepted, later.rows_replayed, later.rows_rejected) == (7, 0, 7, 0)
        assert later.source_index == first.source_index

    alerts, rejections, runs = _totals(db, first.source_index)
    assert (alerts, rejections, len(runs)) == (6, 1, 3)
    assert sum(r.rows_accepted for r in runs) == alerts
    assert sum(r.rows_rejected for r in runs) == rejections
    with db.read() as session:
        assert DatasetLabelRepository(session).count() == 6
        assert session.execute(select(func.count()).select_from(AlertNormalizationIssue)).scalar_one() == 0


def test_same_content_in_gzip_is_a_replay(db, tmp_path):
    header = list(FEATURES)
    text = build_csv(header, rows_from_dicts(header, [ROW_A, ROW_B]))
    first = CsvIngestionService(db).ingest(write_text(tmp_path / "a.csv", text))
    second = CsvIngestionService(db).ingest(write_text(tmp_path / "a.csv.gz", text, gz=True))
    assert second.source_index == first.source_index
    assert (second.rows_accepted, second.rows_replayed) == (0, 2)


def test_edited_file_is_a_new_source(db, tmp_path):
    path, _ = _write(tmp_path, _dataset(3))
    first = CsvIngestionService(db).ingest(path)
    path, _ = _write(tmp_path, _dataset(3)[:2] + [_row(ROW_A, 99)])
    second = CsvIngestionService(db).ingest(path)
    assert second.source_index != first.source_index
    assert (second.rows_accepted, second.rows_replayed) == (3, 0)


# ----------------------------------------------------------------------------- interrupted batches and recovery


def _fail_on_call(monkeypatch, cls, method, call_number, exc=RuntimeError("injected failure")):
    original = getattr(cls, method)
    calls = {"n": 0}

    def wrapper(self, *args, **kwargs):
        calls["n"] += 1
        result = original(self, *args, **kwargs)
        if calls["n"] == call_number:
            raise exc
        return result

    monkeypatch.setattr(cls, method, wrapper)


def test_failed_batch_rolls_back_completely_and_resume_recovers(db, tmp_path, monkeypatch):
    dicts = _dataset(10)
    dicts[1] = _row(ROW_A, 2, rule_level="bad")  # alert with an issue in batch 1
    dicts[5] = _row(ROW_B, 6, rule_level="also-bad")  # alert with an issue in batch 2
    path, _ = _write(tmp_path, dicts)
    service = CsvIngestionService(db, batch_size=4)

    # Batch 2 inserts its alerts, issues and labels, then the counter update fails.
    _fail_on_call(monkeypatch, IngestionRunRepository, "add_counts", 2)
    with pytest.raises(IngestionRunFailed) as info:
        service.ingest(path)
    failed = info.value.summary
    assert failed.status == "failed" and "injected failure" in failed.error
    assert (failed.rows_read, failed.rows_accepted, failed.rows_replayed, failed.rows_rejected) == (4, 4, 0, 0)

    with db.read() as session:
        stored = [a.source_doc_id for a in AlertRepository(session).list_by_source(failed.source_index)]
        issues = session.execute(select(func.count()).select_from(AlertNormalizationIssue)).scalar_one()
        labels = session.execute(select(func.count()).select_from(AlertDatasetLabels)).scalar_one()
    assert stored == ["1", "2", "3", "4"]  # nothing from the failed batch
    assert issues == 1 and labels == 4

    monkeypatch.undo()
    resumed = service.ingest(path)
    assert resumed.status == "completed"
    assert (resumed.rows_read, resumed.rows_accepted, resumed.rows_replayed, resumed.rows_rejected) == (10, 6, 4, 0)

    alerts, rejections, runs = _totals(db, failed.source_index)
    assert alerts == 10 and rejections == 0
    assert [r.status for r in runs] == ["failed", "completed"]
    assert sum(r.rows_accepted for r in runs) == alerts
    with db.read() as session:
        assert session.execute(select(func.count()).select_from(AlertNormalizationIssue)).scalar_one() == 2
        assert session.execute(select(func.count()).select_from(AlertDatasetLabels)).scalar_one() == 10


def test_database_error_during_insert_rolls_back_batch(db, tmp_path, monkeypatch):
    path, _ = _write(tmp_path, _dataset(6))
    _fail_on_call(monkeypatch, AlertRepository, "add_many", 1)
    with pytest.raises(IngestionRunFailed) as info:
        CsvIngestionService(db, batch_size=3).ingest(path)
    assert info.value.summary.rows_read == 0
    alerts, _, runs = _totals(db, info.value.summary.source_index)
    assert alerts == 0 and runs[0].status == "failed"


def test_rejections_are_not_duplicated_after_resume(db, tmp_path, monkeypatch):
    header = list(FEATURES)
    lines = [row_text(header)] + ["bad-row" if n in (2, 6) else row_text([ROW_A[c] for c in header]) for n in range(1, 9)]
    path = write_text(tmp_path / "rej.csv", "\n".join(lines) + "\n")
    service = CsvIngestionService(db, batch_size=4)
    _fail_on_call(monkeypatch, RejectionRepository, "add_many", 2)
    with pytest.raises(IngestionRunFailed):
        service.ingest(path)
    monkeypatch.undo()
    resumed = service.ingest(path)
    assert (resumed.rows_accepted, resumed.rows_replayed, resumed.rows_rejected) == (3, 4, 1)
    alerts, rejections, runs = _totals(db, resumed.source_index)
    assert (alerts, rejections) == (6, 2)
    assert sum(r.rows_rejected for r in runs) == rejections
    assert sum(r.rows_accepted for r in runs) == alerts


def test_run_left_running_keeps_accurate_committed_counts(db, tmp_path, monkeypatch):
    """A process that dies mid-run leaves the run 'running' with counts equal to committed batches."""
    path, _ = _write(tmp_path, _dataset(6))
    service = CsvIngestionService(db, batch_size=2)
    _fail_on_call(monkeypatch, IngestionRunRepository, "add_counts", 2, exc=KeyboardInterrupt())
    monkeypatch.setattr(service, "_fail", lambda run_id, error: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        service.ingest(path)
    source_index = f"csv:{hashlib.sha256(path.read_bytes()).hexdigest()}"
    alerts, _, runs = _totals(db, source_index)
    assert len(runs) == 1
    assert runs[0].status == "running" and runs[0].finished_at is None
    assert (runs[0].rows_read, runs[0].rows_accepted) == (2, 2) and alerts == 2


# ----------------------------------------------------------------------------- dataset label isolation


def test_dataset_labels_are_isolated_from_operational_alerts(db, tmp_path):
    dicts = [_row(ROW_A, 1), dict(_row(ROW_A, 2), target="1", original_label="true_positive", scenario="wilson")]
    path, _ = _write(tmp_path, dicts)
    summary = CsvIngestionService(db).ingest(path)
    with db.read() as session:
        first, second = AlertRepository(session).list_by_source(summary.source_index)
        labels = {a.source_doc_id: DatasetLabelRepository(session).get(a.alert_uid) for a in (first, second)}

    alert_columns = {c.key for c in inspect(Alert).columns}
    assert alert_columns.isdisjoint(LABELS)
    assert not any(rel.mapper.class_ is AlertDatasetLabels for rel in inspect(Alert).relationships)
    operational = alert_columns - {"alert_uid", "source_doc_id", "raw_record", "ingested_at"}
    assert {c: getattr(first, c) for c in operational} == {c: getattr(second, c) for c in operational}
    assert (labels["1"].target, labels["1"].original_label, labels["1"].scenario) == ("0", "false_positive", "fox")
    assert (labels["2"].target, labels["2"].original_label, labels["2"].scenario) == ("1", "true_positive", "wilson")
    assert labels["1"].duplicate_group_id == "g1" and labels["2"].duplicate_group_id == "g2"


def test_dataset_duplicate_group_id_does_not_drive_application_duplicates(db, tmp_path):
    dicts = [_row(ROW_A, n) for n in (3, 6, 9)]  # all share duplicate_group_id "g0"
    path, _ = _write(tmp_path, dicts)
    summary = CsvIngestionService(db).ingest(path)
    with db.read() as session:
        alerts = AlertRepository(session).list_by_source(summary.source_index)
    assert len(alerts) == 3
    assert all(a.is_duplicate_of is None and a.occurrence_count == 1 and a.fingerprint is None for a in alerts)


def test_labels_absent_when_csv_has_no_label_columns(db, tmp_path):
    header = list(FEATURES)
    path = write_text(tmp_path / "nolabels.csv", build_csv(header, rows_from_dicts(header, [ROW_A])))
    CsvIngestionService(db).ingest(path)
    with db.read() as session:
        assert session.execute(select(func.count()).select_from(AlertDatasetLabels)).scalar_one() == 0


# ----------------------------------------------------------------------------- CLI


def test_csv_cli_ingests_and_replays(tmp_path):
    from tests.dbsupport import make_database

    db_path = tmp_path / "cli.db"
    make_database(db_path).dispose()
    path, _ = _write(tmp_path, _dataset(3))
    command = [sys.executable, "-m", "socmation.ingestion.csv_cli", str(path), "--database", str(db_path), "--batch-size", "2"]
    first = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "status       completed" in first.stdout and "accepted   3" in first.stdout
    assert "format       csv\n" in first.stdout
    second = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert second.returncode == 0 and "replayed   3" in second.stdout and "accepted   0" in second.stdout


def test_csv_cli_refuses_missing_or_unmigrated_database(tmp_path):
    path, _ = _write(tmp_path, _dataset(1))
    base = [sys.executable, "-m", "socmation.ingestion.csv_cli", str(path), "--database"]
    missing = subprocess.run(base + [str(tmp_path / "none.db")], capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert missing.returncode == 2 and "does not exist" in missing.stdout
    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")
    unmigrated = subprocess.run(base + [str(empty)], capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert unmigrated.returncode == 2 and "schema revision" in unmigrated.stdout


def test_csv_cli_reports_failed_run(tmp_path):
    from tests.dbsupport import make_database

    db_path = tmp_path / "cli.db"
    make_database(db_path).dispose()
    bad = write_text(tmp_path / "bad.csv", "a,b\n1,2\n")
    result = subprocess.run(
        [sys.executable, "-m", "socmation.ingestion.csv_cli", str(bad), "--database", str(db_path)],
        capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120,
    )
    assert result.returncode == 1 and "status       failed" in result.stdout and "missing required columns" in result.stdout
