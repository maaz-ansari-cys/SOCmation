"""M3 service end to end: duplicates, groups, enrichment, replay separation, rollback, immutability, isolation."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone

import pytest
from sqlalchemy import event, func, select, text
from sqlalchemy.exc import IntegrityError

from socmation.config.settings import CorrelationConfig, PriorityConfig
from socmation.ingestion.csv_ingest import CsvIngestionService
from socmation.persistence.models import Alert, AlertAssessment, AlertGroup, MlPrediction
from socmation.persistence.repositories import AlertRepository, CorrelationRepository
from socmation.processing.correlation_service import AlertCorrelationService
from socmation.processing.enrichment import AssetInventory, AssetInventoryError
from tests.conftest import PROJECT_ROOT
from tests.dbsupport import FEATURES, ROW_A, build_csv, make_database, rows_from_dicts, write_text
from tests.m3support import INGESTED, T0, insert, wazuh_alert

NOW = datetime(2026, 12, 11, 13, 0, tzinfo=timezone.utc)


@pytest.fixture()
def db(tmp_path):
    database = make_database(tmp_path / "m3.db")
    yield database
    database.dispose()


def service(db, config=None, **kwargs):
    return AlertCorrelationService(db, config or CorrelationConfig(), clock=lambda: NOW, **kwargs)


def state(db, uid):
    with db.read() as session:
        repo = CorrelationRepository(session)
        alert = AlertRepository(session).get(uid)
        processing = repo.processing_for(uid)
        group = repo.group(alert.group_id) if alert.group_id else None
        enrichments = {(e.source, e.attribute): e.value for e in repo.enrichments_for(uid)}
    return alert, processing, group, enrichments


# ----------------------------------------------------------------------------- duplicates


def test_same_fingerprint_in_window_is_a_linked_duplicate(db):
    uids = insert(db, wazuh_alert("a", seconds=10), wazuh_alert("b", seconds=200), wazuh_alert("c", seconds=299))
    summary = service(db).process_pending()
    assert (summary.originals, summary.duplicates, summary.groups_created) == (1, 2, 1)

    first, p_first, group, _ = state(db, uids["a"])
    assert first.is_duplicate_of is None and first.occurrence_count == 3 and first.group_id == group.id
    assert p_first.dedup_status == "original" and p_first.group_status == "grouped"
    for doc in ("b", "c"):
        dup, p_dup, dup_group, _ = state(db, uids[doc])
        assert dup.is_duplicate_of == uids["a"] and dup.occurrence_count == 1
        assert dup.group_id is None and dup_group is None
        assert p_dup.dedup_status == "duplicate" and p_dup.group_status == "not_grouped_duplicate"
        assert uids["a"] in p_dup.dedup_reason
        assert dup.fingerprint == first.fingerprint
    with db.read() as session:
        assert AlertRepository(session).count() == 3  # duplicates retained


def test_same_fingerprint_in_next_window_is_a_new_original(db):
    uids = insert(db, wazuh_alert("a", seconds=10), wazuh_alert("b", seconds=310))
    service(db).process_pending()
    a, pa, ga, _ = state(db, uids["a"])
    b, pb, gb, _ = state(db, uids["b"])
    assert pa.dedup_status == pb.dedup_status == "original"
    assert a.occurrence_count == b.occurrence_count == 1
    assert ga.id == gb.id and ga.alert_count == 2  # still correlated in the same hour window


def test_distinct_alerts_with_same_key_are_correlated_not_duplicates(db):
    uids = insert(
        db,
        wazuh_alert("fail", seconds=10),
        wazuh_alert("brute", seconds=20, rule_id="5712", rule_level=10, rule_description="sshd: brute force"),
        wazuh_alert("login", seconds=30, rule_id="5715", rule_description="sshd: authentication success"),
    )
    summary = service(db).process_pending()
    assert (summary.originals, summary.duplicates, summary.grouped, summary.groups_created) == (3, 0, 3, 1)
    groups = {state(db, uid)[0].group_id for uid in uids.values()}
    assert len(groups) == 1
    _, _, group, _ = state(db, uids["fail"])
    assert group.alert_count == 3 and group.correlation_key == 'agent_id="001"|src_ip="203.0.113.9"'
    assert json.loads(group.key_strategy_json) == ["agent_id", "src_ip"]
    assert (group.first_seen, group.last_activity) == (
        datetime(2026, 12, 11, 10, 0, 10, tzinfo=timezone.utc), datetime(2026, 12, 11, 10, 0, 30, tzinfo=timezone.utc)
    )
    assert (group.window_start, group.window_end) == (T0, datetime(2026, 12, 11, 11, 0, tzinfo=timezone.utc))


def test_different_agents_or_windows_form_different_groups(db):
    uids = insert(
        db,
        wazuh_alert("a", seconds=10),
        wazuh_alert("other_agent", seconds=20, agent_id="002", agent_name="web-02"),
        wazuh_alert("next_hour", seconds=3700, rule_id="5715"),
    )
    service(db).process_pending()
    assert len({state(db, uid)[0].group_id for uid in uids.values()}) == 3


def test_fallback_key_strategy_without_source_address(db):
    uids = insert(db, wazuh_alert("fim1", seconds=1, src_ip=None, rule_id="550"), wazuh_alert("fim2", seconds=2, src_ip=None, rule_id="554"))
    service(db).process_pending()
    a, _, group, _ = state(db, uids["fim1"])
    assert json.loads(group.key_strategy_json) == ["agent_id", "rule_groups_json"] and group.alert_count == 2


def test_alerts_without_keys_or_entities_get_their_own_group_and_are_not_deduplicated(db):
    no_entity = dict(agent_id=None, agent_name=None, agent_ip=None, src_ip=None)
    uids = insert(db, wazuh_alert("x", seconds=1, **no_entity), wazuh_alert("y", seconds=1, **no_entity))
    summary = service(db).process_pending()
    assert (summary.ineligible, summary.own_group, summary.groups_created) == (2, 2, 2)
    for uid in uids.values():
        alert, processing, group, _ = state(db, uid)
        assert alert.fingerprint is None and alert.is_duplicate_of is None
        assert processing.dedup_status == "ineligible" and processing.dedup_window_start is None
        assert processing.group_status == "own_group"
        assert group.correlation_key is None and group.alert_count == 1


def test_csv_dataset_rows_are_never_merged(db, tmp_path):
    header = list(FEATURES) + ["notes"]
    rows = [dict(ROW_A, notes="") for _ in range(6)]  # six identical dataset rows
    path = write_text(tmp_path / "same.csv", build_csv(header, rows_from_dicts(header, rows)))
    CsvIngestionService(db).ingest(path)
    summary = service(db).process_pending()
    assert (summary.processed, summary.duplicates, summary.ineligible, summary.own_group) == (6, 0, 6, 6)
    assert summary.used_ingested_at == 6
    with db.read() as session:
        alerts = session.execute(select(Alert)).scalars().all()
    assert all(a.is_duplicate_of is None and a.occurrence_count == 1 for a in alerts)
    assert len({a.group_id for a in alerts}) == 6
    _, processing, _, _ = state(db, alerts[0].alert_uid)
    assert processing.time_basis == "ingested_at" and processing.reference_time == alerts[0].ingested_at


def test_event_time_used_when_present(db):
    uids = insert(db, wazuh_alert("a", seconds=42))
    service(db).process_pending()
    _, processing, _, _ = state(db, uids["a"])
    assert processing.time_basis == "event_timestamp"
    assert processing.reference_time == datetime(2026, 12, 11, 10, 0, 42, tzinfo=timezone.utc)


def test_missing_event_time_falls_back_to_ingested_at(db):
    uids = insert(db, wazuh_alert("a", seconds=None))
    service(db).process_pending()
    _, processing, group, _ = state(db, uids["a"])
    assert processing.time_basis == "ingested_at" and processing.reference_time == INGESTED
    assert group.window_start == INGESTED


def test_late_arriving_alert_joins_existing_window(db):
    first = insert(db, wazuh_alert("later", seconds=200))
    service(db).process_pending()
    second = insert(db, wazuh_alert("earlier", seconds=5))
    service(db).process_pending()
    later, _, group, _ = state(db, first["later"])
    earlier, processing, _, _ = state(db, second["earlier"])
    assert earlier.is_duplicate_of == first["later"] and later.occurrence_count == 2
    assert processing.dedup_status == "duplicate"
    assert group.alert_count == 1  # duplicates are represented by the original


# ----------------------------------------------------------------------------- replay is separate


def test_replay_is_not_duplicate_detection(db, tmp_path):
    header = list(FEATURES)
    path = write_text(tmp_path / "r.csv", build_csv(header, rows_from_dicts(header, [ROW_A, ROW_A])))
    CsvIngestionService(db).ingest(path)
    first = service(db).process_pending()
    replay = CsvIngestionService(db).ingest(path)
    second = service(db).process_pending()
    assert replay.rows_replayed == 2 and replay.rows_accepted == 0
    assert first.processed == 2 and second.processed == 0
    with db.read() as session:
        assert AlertRepository(session).count() == 2


def test_processing_is_idempotent(db):
    insert(db, wazuh_alert("a", seconds=1), wazuh_alert("b", seconds=2))
    assert service(db).process_pending().processed == 2
    assert service(db).process_pending().processed == 0
    _, _, group, _ = state(db, insert(db, wazuh_alert("c", seconds=3))["c"])
    assert service(db).process_pending().processed == 1


def test_batches_and_rollback(db, monkeypatch):
    uids = insert(db, *[wazuh_alert(f"d{n}", seconds=n) for n in range(6)])
    svc = service(db, batch_size=2)
    original = CorrelationRepository.add_processing
    calls = {"n": 0}

    def failing(self, row):
        calls["n"] += 1
        original(self, row)
        if calls["n"] == 3:  # first alert of batch 2
            raise RuntimeError("injected")

    monkeypatch.setattr(CorrelationRepository, "add_processing", failing)
    with pytest.raises(RuntimeError):
        svc.process_pending()
    first, _, group, _ = state(db, uids["d0"])
    assert first.occurrence_count == 2  # d1 only; batch 2 (d2, d3) rolled back
    assert group.alert_count == 1
    for doc in ("d2", "d3"):
        alert, processing, _, enrichments = state(db, uids[doc])
        assert processing is None and alert.is_duplicate_of is None and alert.fingerprint is None and enrichments == {}

    monkeypatch.undo()
    summary = svc.process_pending()
    assert summary.processed == 4
    first, _, group, _ = state(db, uids["d0"])
    assert first.occurrence_count == 6 and group.alert_count == 1


# ----------------------------------------------------------------------------- evidence protection


def test_database_refuses_changes_to_alert_evidence(db):
    uids = insert(db, wazuh_alert("a"))
    for statement in (
        "UPDATE alerts SET raw_record = 'tampered'",
        "UPDATE alerts SET source_doc_id = 'z'",
        "UPDATE alerts SET rule_level = 15",
        "UPDATE alerts SET event_timestamp = NULL",
        "DELETE FROM alerts",
    ):
        with pytest.raises(IntegrityError):
            with db.write() as session:
                session.execute(text(statement))
    alert, _, _, _ = state(db, uids["a"])
    assert alert.raw_record.startswith("{") and alert.rule_level == 5


def test_m2_assessments_are_untouched(db):
    uids = insert(db, wazuh_alert("a", seconds=1), wazuh_alert("b", seconds=2))
    with db.write() as session:
        for uid in uids.values():
            session.add(AlertAssessment(
                alert_uid=uid, model_set_id="m" * 64, priority_config_version="p" * 64, assessed_at=NOW,
                scoring_status="not_scoreable", not_scoreable_reasons_json="[]", primary_model="logistic_regression",
                wazuh_severity=5, priority="P4", priority_points=15.0, priority_breakdown_json="{}", queue="triage_review",
            ))
    def snapshot():
        with db.read() as session:
            rows = session.execute(select(AlertAssessment)).scalars().all()
            return [{c: getattr(r, c) for c in r.__table__.columns.keys()} for r in rows]

    before = snapshot()
    service(db).process_pending()
    assert snapshot() == before


# ----------------------------------------------------------------------------- enrichment


def write_inventory(tmp_path, rows, header="match_field,match_value,owner,criticality"):
    path = tmp_path / "assets.csv"
    path.write_text(header + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    return path


def test_asset_inventory_enrichment(db, tmp_path):
    inventory = AssetInventory.load(write_inventory(tmp_path, [
        "agent_id,001,Web team,high",
        "agent_name,db-01,DBA team,critical",
        "agent_ip,10.0.0.9,,low",
    ]))
    uids = insert(
        db,
        wazuh_alert("by_id", seconds=1),
        wazuh_alert("by_name", seconds=2, agent_id="007", agent_name="db-01", src_ip="198.51.100.1"),
        wazuh_alert("by_ip", seconds=3, agent_id="008", agent_name="x", agent_ip="10.0.0.9", src_ip="198.51.100.2"),
        wazuh_alert("unknown", seconds=4, agent_id="009", agent_name="y", agent_ip="10.9.9.9", src_ip="198.51.100.3"),
    )
    summary = service(db, asset_inventory=inventory).process_pending()
    assert summary.asset_matches == 3
    asset = lambda uid: {k[1]: v for k, v in state(db, uid)[3].items() if k[0] == "asset_inventory"}  # noqa: E731
    assert asset(uids["by_id"]) == {"matched_on": "agent_id=001", "owner": "Web team", "criticality": "high"}
    assert asset(uids["by_name"]) == {"matched_on": "agent_name=db-01", "owner": "DBA team", "criticality": "critical"}
    assert asset(uids["by_ip"]) == {"matched_on": "agent_ip=10.0.0.9", "criticality": "low"}  # empty owner not recorded
    assert asset(uids["unknown"]) == {}
    with db.read() as session:
        refs = {e.source_ref for e in CorrelationRepository(session).enrichments_for(uids["by_id"]) if e.source == "asset_inventory"}
    assert refs == {f"asset_inventory:{inventory.sha256}"}


def test_internal_history_enrichment(db):
    uids = insert(db, wazuh_alert("first", seconds=1), wazuh_alert("second", seconds=50, rule_id="5715"),
                  wazuh_alert("no_entity", seconds=60, agent_id=None, agent_name=None, agent_ip=None, src_ip=None))
    service(db).process_pending()
    first = state(db, uids["first"])[3]
    second = state(db, uids["second"])[3]
    assert first[("internal_history", "agent_id.prior_alert_count")] == "0"
    assert ("internal_history", "agent_id.first_seen") not in first
    assert second[("internal_history", "agent_id.prior_alert_count")] == "1"
    assert second[("internal_history", "agent_id.first_seen")] == "2026-12-11T10:00:01+00:00"
    assert second[("internal_history", "src_ip.prior_alert_count")] == "1"
    assert state(db, uids["no_entity"])[3] == {}  # nothing to look up, nothing recorded


@pytest.mark.parametrize(
    "header, rows, message",
    [
        ("host,owner", ["a,b"], "header"),
        (None, ["hostname,x,o,high"], "match_field"),
        (None, ["agent_id,001,o,extreme"], "criticality"),
        (None, ["agent_id,,o,high"], "match_value is empty"),
        (None, ["agent_id,001,o,high", "agent_id,001,p,low"], "duplicate"),
    ],
)
def test_invalid_inventory_is_refused(tmp_path, header, rows, message):
    path = write_inventory(tmp_path, rows, **({"header": header} if header else {}))
    with pytest.raises(AssetInventoryError, match=message):
        AssetInventory.load(path)


def test_missing_inventory_file_is_refused(tmp_path):
    with pytest.raises(AssetInventoryError, match="cannot read"):
        AssetInventory.load(tmp_path / "absent.csv")


# ----------------------------------------------------------------------------- label isolation


def test_processing_never_reads_dataset_labels(db, tmp_path):
    header = list(FEATURES) + ["scenario", "target", "original_label", "duplicate_group_id"]
    rows = [dict(ROW_A, scenario="fox", target="1", original_label="tp", duplicate_group_id="g1") for _ in range(3)]
    CsvIngestionService(db).ingest(write_text(tmp_path / "l.csv", build_csv(header, rows_from_dicts(header, rows))))
    insert(db, wazuh_alert("a"))
    statements = []
    listener = lambda conn, cursor, statement, *args: statements.append(statement)  # noqa: E731
    event.listen(db.engine, "before_cursor_execute", listener)
    try:
        summary = service(db).process_pending()
    finally:
        event.remove(db.engine, "before_cursor_execute", listener)
    assert summary.processed == 4 and summary.duplicates == 0
    for name in ("alert_dataset_labels", "original_label", "duplicate_group_id", "scenario"):
        assert not [s for s in statements if name in s]


# ----------------------------------------------------------------------------- CLI


def test_correlate_cli(tmp_path):
    db_path = tmp_path / "cli.db"
    database = make_database(db_path)
    insert(database, wazuh_alert("a", seconds=1), wazuh_alert("b", seconds=2), wazuh_alert("c", seconds=3, rule_id="5715"))
    database.dispose()
    command = [sys.executable, "-m", "socmation.processing.correlate_cli", "--database", str(db_path)]
    first = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "processed        3" in first.stdout and "duplicate      1" in first.stdout and "groups created   1" in first.stdout
    second = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert second.returncode == 0 and "processed        0" in second.stdout
