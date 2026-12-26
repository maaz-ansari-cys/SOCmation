"""M1 closeout: content-based source identity across .csv/.csv.gz, and interrupted-run handling."""

from __future__ import annotations

import gzip
import hashlib
import io
from datetime import datetime, timedelta, timezone

import pytest

from socmation.ingestion.csv_ingest import CsvIngestionService
from socmation.persistence.repositories import AlertRepository, IngestionRunRepository, RejectionRepository
from tests.dbsupport import FEATURES, ROW_A, ROW_B, build_csv, rows_from_dicts, row_text, write_text

HEADER = list(FEATURES)


class ManualClock:
    """Advances one millisecond per call; ``advance`` jumps forward."""

    def __init__(self) -> None:
        self.now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        self.now += timedelta(milliseconds=1)
        return self.now

    def advance(self, **kwargs) -> None:
        self.now += timedelta(**kwargs)


def _text(count: int = 6) -> str:
    return build_csv(HEADER, rows_from_dicts(HEADER, [ROW_A if n % 2 else ROW_B for n in range(1, count + 1)]))


def _gzip_bytes(data: bytes, *, mtime: int, filename: str) -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(filename=filename, mode="wb", fileobj=buffer, mtime=mtime) as handle:
        handle.write(data)
    return buffer.getvalue()


# ----------------------------------------------------------------------------- 1. identity over decompressed content


def test_plain_and_gzip_inputs_share_identity_and_keep_their_own_provenance(db, tmp_path):
    content = _text().encode("utf-8")
    plain = tmp_path / "alerts.csv"
    plain.write_bytes(content)
    gz_one = tmp_path / "alerts.csv.gz"
    gz_one.write_bytes(_gzip_bytes(content, mtime=1_700_000_000, filename="alerts.csv"))
    gz_two = tmp_path / "renamed-export.gz"
    gz_two.write_bytes(_gzip_bytes(content, mtime=1_800_000_000, filename="other-name.csv"))
    assert gz_one.read_bytes() != gz_two.read_bytes()  # different compressed bytes, same content

    service = CsvIngestionService(db)
    first, second, third = (service.ingest(p) for p in (plain, gz_one, gz_two))

    expected = hashlib.sha256(content).hexdigest()
    for summary in (first, second, third):
        assert summary.status == "completed"
        assert summary.source_sha256 == expected and summary.source_index == f"csv:{expected}"
    assert hashlib.sha256(gz_one.read_bytes()).hexdigest() != expected
    assert (first.rows_accepted, second.rows_accepted, third.rows_accepted) == (6, 0, 0)
    assert (second.rows_replayed, third.rows_replayed) == (6, 6)

    with db.read() as session:
        runs = IngestionRunRepository(session).list_for_source(f"csv:{expected}")
        assert AlertRepository(session).count(f"csv:{expected}") == 6
    assert [(r.source_name, r.source_format) for r in runs] == [
        ("alerts.csv", "csv"),
        ("alerts.csv.gz", "csv+gzip"),
        ("renamed-export.gz", "csv+gzip"),
    ]
    assert [r.source_path for r in runs] == [str(p.resolve()) for p in (plain, gz_one, gz_two)]
    assert (first.source_format, second.source_format) == ("csv", "csv+gzip")


def test_format_is_detected_from_content_not_extension(db, tmp_path):
    content = _text(2).encode("utf-8")
    misnamed = tmp_path / "looks-plain.csv"
    misnamed.write_bytes(_gzip_bytes(content, mtime=0, filename=""))
    summary = CsvIngestionService(db).ingest(misnamed)
    assert summary.status == "completed" and summary.source_format == "csv+gzip"
    assert summary.source_sha256 == hashlib.sha256(content).hexdigest()


def test_unreadable_file_has_no_format(db, tmp_path):
    summary = CsvIngestionService(db).ingest(tmp_path / "absent.csv")
    assert summary.status == "failed" and summary.source_format is None


# ----------------------------------------------------------------------------- 2. interrupted runs


def _kill_during_batch(monkeypatch, service, batch_number):
    """Simulate a process that dies mid-run: the batch rolls back and the run is never finished."""
    original = IngestionRunRepository.add_counts
    calls = {"n": 0}

    def dying(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == batch_number:
            raise KeyboardInterrupt
        return original(self, *args, **kwargs)

    monkeypatch.setattr(IngestionRunRepository, "add_counts", dying)
    monkeypatch.setattr(service, "_fail", lambda run_id, error: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        service.ingest(service._path)
    monkeypatch.undo()


def _setup(db, tmp_path, *, rows=6, batch_size=2):
    path = write_text(tmp_path / "alerts.csv", _text(rows))
    clock = ManualClock()
    service = CsvIngestionService(db, batch_size=batch_size, stale_run_after=timedelta(minutes=5), clock=clock)
    service._path = path
    return path, clock, service


def _snapshot_alerts(db, source_index):
    with db.read() as session:
        return [
            (a.alert_uid, a.source_doc_id, a.ingestion_run_id, a.raw_record, a.ingested_at, a.rule_level)
            for a in AlertRepository(session).list_by_source(source_index)
        ]


def test_stale_interrupted_run_is_marked_abandoned_without_touching_its_data(db, tmp_path, monkeypatch):
    path, clock, service = _setup(db, tmp_path)
    _kill_during_batch(monkeypatch, service, 2)
    source_index = f"csv:{hashlib.sha256(path.read_bytes()).hexdigest()}"

    with db.read() as session:
        (killed,) = IngestionRunRepository(session).list_for_source(source_index)
        killed_before = {c: getattr(killed, c) for c in killed.__table__.columns.keys()}
    committed_before = _snapshot_alerts(db, source_index)
    assert killed.status == "running" and (killed.rows_read, killed.rows_accepted) == (2, 2)
    assert killed.last_activity_at > killed.started_at  # heartbeat from batch 1
    assert len(committed_before) == 2

    clock.advance(minutes=10)
    resumed = service.ingest(path)

    assert resumed.status == "completed"
    assert resumed.abandoned_run_ids == (killed.id,) and resumed.possibly_active_run_ids == ()
    assert (resumed.rows_read, resumed.rows_accepted, resumed.rows_replayed, resumed.rows_rejected) == (6, 4, 2, 0)

    with db.read() as session:
        runs = IngestionRunRepository(session).list_for_source(source_index)
        killed_after = {c: getattr(runs[0], c) for c in runs[0].__table__.columns.keys()}
    changed = {k for k in killed_before if killed_before[k] != killed_after[k]}
    assert changed == {"status", "finished_at", "error"}
    assert killed_after["status"] == "abandoned"
    assert killed_after["finished_at"] < runs[1].finished_at
    assert f"detected by run {resumed.run_id}" in killed_after["error"]
    assert (killed_after["rows_read"], killed_after["rows_accepted"], killed_after["rows_replayed"]) == (2, 2, 0)

    committed_after = _snapshot_alerts(db, source_index)
    assert committed_after[:2] == committed_before  # same uids, run ids, raw text and timestamps
    assert len(committed_after) == 6
    assert sum(r.rows_accepted for r in runs) == len(committed_after)


def test_recent_interrupted_run_is_left_running_then_abandoned_once_stale(db, tmp_path, monkeypatch):
    path, clock, service = _setup(db, tmp_path)
    _kill_during_batch(monkeypatch, service, 2)

    clock.advance(minutes=1)
    second = service.ingest(path)
    assert second.status == "completed"
    assert second.abandoned_run_ids == () and len(second.possibly_active_run_ids) == 1
    (killed_id,) = second.possibly_active_run_ids
    assert (second.rows_accepted, second.rows_replayed) == (4, 2)
    with db.read() as session:
        assert IngestionRunRepository(session).get(killed_id).status == "running"

    clock.advance(minutes=10)
    third = service.ingest(path)
    assert third.abandoned_run_ids == (killed_id,)
    assert (third.rows_accepted, third.rows_replayed) == (0, 6)
    with db.read() as session:
        runs = IngestionRunRepository(session).list_for_source(second.source_index)
        assert AlertRepository(session).count(second.source_index) == 6
    assert [r.status for r in runs] == ["abandoned", "completed", "completed"]
    assert sum(r.rows_accepted for r in runs) == 6


def test_only_runs_of_the_same_source_are_examined(db, tmp_path, monkeypatch):
    path, clock, service = _setup(db, tmp_path)
    _kill_during_batch(monkeypatch, service, 2)
    other = write_text(tmp_path / "other.csv", _text(3) + row_text([ROW_A[c] for c in HEADER]) + "\r\n")
    clock.advance(minutes=10)
    summary = service.ingest(other)
    assert summary.status == "completed" and summary.abandoned_run_ids == ()
    source_index = f"csv:{hashlib.sha256(path.read_bytes()).hexdigest()}"
    with db.read() as session:
        (killed,) = IngestionRunRepository(session).list_for_source(source_index)
    assert killed.status == "running"


def test_finished_runs_are_never_abandoned(db, tmp_path):
    path, clock, service = _setup(db, tmp_path)
    bad = write_text(tmp_path / "bad.csv", "rule_id\n1\n")
    completed = service.ingest(path)
    failed = service.ingest(bad)
    clock.advance(days=1)
    again = service.ingest(path)
    service.ingest(bad)
    assert again.abandoned_run_ids == ()
    with db.read() as session:
        runs = IngestionRunRepository(session)
        assert runs.get(completed.run_id).status == "completed"
        assert runs.get(failed.run_id).status == "failed"


def test_heartbeat_tracks_every_committed_batch(db, tmp_path):
    path, clock, service = _setup(db, tmp_path, rows=6, batch_size=2)
    summary = service.ingest(path)
    with db.read() as session:
        run = IngestionRunRepository(session).get(summary.run_id)
    assert run.last_activity_at == run.finished_at
    assert run.started_at < run.last_activity_at


def test_rejections_of_abandoned_run_are_kept_and_not_recounted(db, tmp_path, monkeypatch):
    lines = [row_text(HEADER)] + ["bad-row" if n in (1, 5) else row_text([ROW_A[c] for c in HEADER]) for n in range(1, 7)]
    path = write_text(tmp_path / "alerts.csv", "\n".join(lines) + "\n")
    clock = ManualClock()
    service = CsvIngestionService(db, batch_size=2, stale_run_after=timedelta(minutes=5), clock=clock)
    service._path = path
    _kill_during_batch(monkeypatch, service, 2)
    clock.advance(minutes=10)
    resumed = service.ingest(path)
    assert len(resumed.abandoned_run_ids) == 1
    assert (resumed.rows_accepted, resumed.rows_replayed, resumed.rows_rejected) == (3, 2, 1)
    with db.read() as session:
        rejections = RejectionRepository(session).list_for_source(resumed.source_index)
        runs = IngestionRunRepository(session).list_for_source(resumed.source_index)
    assert [(r.row_number, r.ingestion_run_id) for r in rejections] == [(1, runs[0].id), (5, runs[1].id)]
    assert sum(r.rows_rejected for r in runs) == len(rejections) == 2
