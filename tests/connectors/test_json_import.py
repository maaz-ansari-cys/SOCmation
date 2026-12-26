"""Wazuh JSON / JSONL file import (offline): formats, identity, replay, malformed records, large files, CSV coexistence."""

from __future__ import annotations

import gzip
import io
import json

from sqlalchemy import func, select

from socmation.connectors.sync import IndexerSync
from socmation.ingestion import json_cli
from socmation.ingestion.csv_ingest import CsvIngestionService
from socmation.ingestion.json_ingest import EXPORT_SOURCE_INDEX, JsonIngestionService
from socmation.persistence.models import Alert, IngestionRejection
from tests.m6support import FakeIndexer, manager_rootcheck, profile, secrets, ssh_failure


def service(db, **kwargs):
    return JsonIngestionService(db, batch_size=kwargs.pop("batch_size", 2), **kwargs)


def alerts(db):
    with db.read() as session:
        return session.execute(select(Alert).order_by(Alert.event_timestamp, Alert.source_doc_id)).scalars().all()


def count(db, model):
    with db.read() as session:
        return session.scalar(select(func.count()).select_from(model))


def jsonl(path, items):
    path.write_text("".join(json.dumps(i) + "\n" for i in items), encoding="utf-8")
    return path


def test_jsonl_alerts_keep_exact_lines_and_get_content_identity(db, tmp_path):
    items = [ssh_failure(s) for s in range(3)] + [manager_rootcheck(9)]
    path = jsonl(tmp_path / "alerts.json.jsonl", items)
    summary = service(db).ingest(path)
    assert (summary.status, summary.rows_read, summary.rows_accepted, summary.source_format) == ("completed", 4, 4, "jsonl")
    stored = alerts(db)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert sorted(a.raw_record for a in stored) == sorted(lines)
    assert all(a.source_index == EXPORT_SOURCE_INDEX and a.source_doc_id.startswith("sha256:") for a in stored)
    assert {a.rule_id for a in stored} == {"5760", "510"}


def test_repeated_import_and_grown_file_never_duplicate(db, tmp_path):
    path = jsonl(tmp_path / "alerts.jsonl", [ssh_failure(s) for s in range(3)])
    service(db).ingest(path)
    again = service(db).ingest(path)
    assert (again.rows_accepted, again.rows_replayed) == (0, 3)
    jsonl(path, [ssh_failure(s) for s in range(5)])  # alerts.json grew by two lines
    grown = service(db).ingest(path)
    assert (grown.rows_accepted, grown.rows_replayed) == (2, 3) and len(alerts(db)) == 5


def test_same_alert_in_json_and_jsonl_is_one_alert(db, tmp_path):
    items = [ssh_failure(1), ssh_failure(2)]
    service(db).ingest(jsonl(tmp_path / "a.jsonl", items))
    (tmp_path / "b.json").write_text(json.dumps(items, indent=2), encoding="utf-8")
    summary = service(db).ingest(tmp_path / "b.json")
    assert (summary.rows_accepted, summary.rows_replayed, summary.source_format) == (0, 2, "json")


def test_indexer_export_uses_indexer_identity_shared_with_the_live_connector(db, tmp_path):
    fake = FakeIndexer()
    ids = [fake.add(ssh_failure(s)) for s in range(4)]
    response = {"hits": {"hits": [{"_index": i, "_id": d, "_source": ssh_failure(n)} for n, (i, d) in enumerate(ids[:2])]}}
    (tmp_path / "export.json").write_text(json.dumps(response), encoding="utf-8")
    imported = service(db).ingest(tmp_path / "export.json")
    assert imported.rows_accepted == 2
    resolver, registry = secrets()
    live = IndexerSync(db, profile(), secrets=resolver, registry=registry, transport=fake.transport).run()
    assert (live.accepted, live.replayed) == (2, 2)
    assert sorted((a.source_index, a.source_doc_id) for a in alerts(db)) == sorted(ids)


def test_malformed_records_are_rejections_and_replayed_on_reimport(db, tmp_path):
    path = tmp_path / "mixed.jsonl"
    path.write_text("\n".join([
        json.dumps(ssh_failure(1)), "{not json", "", "[1, 2]", json.dumps({"_id": "x", "_index": "wazuh-alerts-4.x-a"}),
        json.dumps(ssh_failure(2)),
    ]) + "\n", encoding="utf-8")
    first = service(db).ingest(path)
    assert (first.rows_read, first.rows_accepted, first.rows_rejected) == (5, 2, 3)  # the blank line is not a record
    with db.read() as session:
        rows = session.execute(select(IngestionRejection).order_by(IngestionRejection.row_number)).scalars().all()
    assert [r.row_number for r in rows] == [2, 4, 5] and rows[0].raw_record == "{not json"
    assert "invalid JSON" in rows[0].reason and "_source" in rows[2].reason
    again = service(db).ingest(path)
    assert (again.rows_accepted, again.rows_rejected, again.rows_replayed) == (0, 0, 5)
    assert count(db, IngestionRejection) == 3


def test_missing_fields_and_bad_values_follow_m1_rules(db, tmp_path):
    bare = {"timestamp": "2026-12-11T14:00:00.000+0000", "rule": {"id": "5710", "level": "x"}}
    service(db).ingest(jsonl(tmp_path / "x.jsonl", [bare]))
    (alert,) = alerts(db)
    assert (alert.rule_id, alert.rule_level, alert.decoder, alert.agent_id) == ("5710", None, None, None)


def test_large_gzip_jsonl_is_batched(db, tmp_path):
    path = tmp_path / "big.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        for n in range(3000):
            handle.write(json.dumps(ssh_failure(n, alert_id=f"id{n}")) + "\n")
    summary = JsonIngestionService(db, batch_size=500).ingest(path)
    assert (summary.status, summary.rows_accepted, summary.source_format) == ("completed", 3000, "jsonl+gzip")


def test_file_level_problems_fail_the_run(db, tmp_path):
    (tmp_path / "bad.json").write_text("{broken", encoding="utf-8")
    assert service(db).ingest(tmp_path / "bad.json").status == "failed"
    (tmp_path / "x.txt").write_text("{}", encoding="utf-8")
    assert "format" in service(db).ingest(tmp_path / "x.txt").error
    (tmp_path / "empty.jsonl").write_bytes(b"")
    assert service(db).ingest(tmp_path / "empty.jsonl").status == "failed"
    (tmp_path / "latin.jsonl").write_bytes('{"a": "caf\xe9"}\n'.encode("latin-1"))
    assert "UTF-8" in service(db).ingest(tmp_path / "latin.jsonl").error
    (tmp_path / "huge.json").write_text(json.dumps([ssh_failure(1)] * 50), encoding="utf-8")
    assert "JSONL" in JsonIngestionService(db, max_document_bytes=1024).ingest(tmp_path / "huge.json").error


def test_csv_ingestion_still_works_next_to_json(db, tmp_path):
    csv_path = tmp_path / "s.csv"
    csv_path.write_text("rule_level,rule_id,rule_groups,decoder,event_name,protocol\n"
                        '5,5710,"[""sshd""]",sshd,sshd: login,tcp\n', encoding="utf-8")
    assert CsvIngestionService(db).ingest(csv_path).rows_accepted == 1
    assert service(db).ingest(jsonl(tmp_path / "a.jsonl", [ssh_failure(1)])).rows_accepted == 1
    assert {a.source_system for a in alerts(db)} == {"csv", "wazuh"}


def test_json_cli_marks_imports_as_historical(db, tmp_path):
    from tests.connectors.test_config_tls_manager import _config_with

    config = _config_with(tmp_path, db.path, [])
    out = io.StringIO()
    path = jsonl(tmp_path / "a.jsonl", [ssh_failure(1)])
    assert json_cli.main([str(path), "--config", str(config)], out=out) == 0
    assert "historical import" in out.getvalue() and "accepted   1" in out.getvalue()
