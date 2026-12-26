"""Wazuh Indexer adapter and incremental synchronization against a mocked Indexer (no network)."""

from __future__ import annotations

import json
import logging
import ssl
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import func, select, text

from socmation.connectors import sync as sync_module
from socmation.connectors.http import ReadOnlyViolation
from socmation.connectors.indexer import IndexerClient
from socmation.connectors.state import acquire_lease, effective_status
from socmation.connectors.sync import IndexerSync
from socmation.persistence.models import Alert, AlertNormalizationIssue, ConnectorRejection, ConnectorState, IngestionRun
from tests.m6support import (
    PASSWORD,
    T0,
    FakeIndexer,
    manager_rootcheck,
    no_source_doc,
    profile,
    secrets,
    ssh_failure,
)


class Clock:
    def __init__(self, start=T0 + timedelta(minutes=5)) -> None:
        self.now = start

    def __call__(self):
        self.now += timedelta(milliseconds=1)
        return self.now


def syncer(db, fake, prof=None, *, clock=None, owner="w1", resolver=None):
    resolver = resolver or secrets()[0]
    registry = resolver._registry
    return IndexerSync(db, prof or profile(), secrets=resolver, registry=registry, clock=clock or Clock(),
                       transport=fake.transport, owner=owner)


def alerts(db):
    with db.read() as session:
        return session.execute(select(Alert).order_by(Alert.event_timestamp, Alert.source_doc_id)).scalars().all()


def state(db, profile_id="lab"):
    with db.read() as session:
        return session.get(ConnectorState, profile_id)


def count(db, model):
    with db.read() as session:
        return session.scalar(select(func.count()).select_from(model))


def searches(fake):
    return [body for method, path, body in fake.requests if path.endswith("/_search")]


# ----------------------------------------------------------------------------- retrieval and normalization


def test_sync_reads_all_pages_across_rotated_indices_and_preserves_provenance(db):
    fake = FakeIndexer()
    ids = [fake.add(ssh_failure(s)) for s in (1, 2, 3, 4)]
    ids.append(fake.add(ssh_failure(86_400 + 5)))  # next day's index
    ids.append(fake.add(manager_rootcheck(86_400 + 6)))
    result = syncer(db, fake).run()
    assert (result.outcome, result.accepted, result.replayed, result.pages) == ("synced", 6, 0, 2)
    stored = alerts(db)
    assert [(a.source_index, a.source_doc_id) for a in stored] == ids
    assert {a.source_index for a in stored} == {"wazuh-alerts-4.x-2026.12.11", "wazuh-alerts-4.x-2026.12.12"}
    first = stored[0]
    assert json.loads(first.raw_record) == ssh_failure(1)
    assert (first.source_system, first.mapping_version, first.raw_format) == ("wazuh", "wazuh-alert/1", "json")
    assert (first.rule_id, first.rule_level, first.decoder, first.agent_id, first.src_ip) == ("5760", 5, "sshd", "001", "203.0.113.9")
    assert json.loads(first.rule_groups_json) == ["syslog", "sshd", "authentication_failed"]
    assert json.loads(first.mitre_ids_json) == ["T1110.001", "T1021.004"]
    assert first.event_timestamp == T0 + timedelta(seconds=1) and first.wazuh_alert_id == ssh_failure(1)["id"]
    with db.read() as session:
        run = session.get(IngestionRun, first.ingestion_run_id)
        assert (run.source_system, run.source_name, run.source_format, run.status) == ("wazuh_indexer", "lab", "indexer", "completed")
        assert (run.rows_read, run.rows_accepted) == (6, 6) and PASSWORD not in run.source_path
    s = state(db)
    assert (s.cursor_index, s.cursor_doc_id) == ids[-1] and s.alerts_ingested == 6


def test_missing_fields_stay_null_without_issues(db):
    fake = FakeIndexer()
    fake.add(manager_rootcheck(1))  # no agent.ip, no data.srcip, no data.protocol, no mitre
    syncer(db, fake).run()
    (alert,) = alerts(db)
    assert (alert.agent_ip, alert.src_ip, alert.protocol, alert.mitre_ids_json) == (None, None, None, None)
    assert (alert.agent_id, alert.rule_id, alert.decoder) == ("000", "510", "rootcheck")
    assert count(db, AlertNormalizationIssue) == 0


def test_malformed_documents_are_kept_as_issues_or_rejections_and_never_block_the_cursor(db):
    fake = FakeIndexer()
    bad_level = ssh_failure(1)
    bad_level["rule"]["level"] = "high"
    bad_rule = ssh_failure(2)
    bad_rule["rule"] = "not-an-object"
    fake.add(bad_level)
    fake.add(bad_rule)
    rejected_id = fake.add(no_source_doc(3))
    last = fake.add(ssh_failure(4))
    result = syncer(db, fake).run()
    assert (result.accepted, result.rejected) == (3, 1)
    with db.read() as session:
        codes = sorted(i.code for i in session.execute(select(AlertNormalizationIssue)).scalars())
        rejection = session.execute(select(ConnectorRejection)).scalar_one()
    assert "invalid_integer" in codes and "invalid_type" in codes
    assert (rejection.source_index, rejection.source_doc_id) == rejected_id and "_source" in rejection.reason
    assert (state(db).cursor_index, state(db).cursor_doc_id) == last
    with db.write() as session:
        session.execute(text("UPDATE connector_state SET cursor_sort_json = NULL, cursor_event_ms = NULL"))
    again = syncer(db, fake).run()
    assert (again.accepted, again.rejected, again.replayed) == (0, 0, 4)
    assert count(db, ConnectorRejection) == 1


def test_empty_index_reports_no_data_and_creates_no_run(db):
    fake = FakeIndexer()
    result = syncer(db, fake).run()
    assert (result.outcome, result.status) == ("synced", "no_data")
    assert count(db, IngestionRun) == 0 and state(db).last_success_at is not None


def test_equal_timestamps_across_page_boundaries_are_all_retrieved_once(db):
    fake = FakeIndexer()
    for n in range(8):
        fake.add(ssh_failure(10, alert_id="1765461610.42"))  # identical timestamps and even identical Wazuh ids
    result = syncer(db, fake).run()
    assert result.accepted == 8 and result.pages == 3
    assert len({a.source_doc_id for a in alerts(db)}) == 8


def test_late_arriving_alert_within_overlap_is_picked_up_and_overlap_is_replay(db):
    fake = FakeIndexer()
    for s in (100, 200, 300):
        fake.add(ssh_failure(s))
    syncer(db, fake).run()
    fake.add(ssh_failure(250))  # indexed late, 50 s before the cursor (overlap 300 s)
    fake.add(ssh_failure(-400))  # 700 s before the cursor: outside the overlap
    result = syncer(db, fake).run()
    assert (result.accepted, result.replayed) == (1, 3)  # the three already stored alerts inside the overlap
    gte = searches(fake)[-1]["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"]
    assert gte == int((T0 + timedelta(seconds=300)).timestamp() * 1000) - 300_000
    assert len(alerts(db)) == 4  # the alert 700 s late is the documented limitation


def test_query_shape_is_read_only_structured_and_sorted(db):
    fake = FakeIndexer()
    for s in range(5):
        fake.add(ssh_failure(s))
    syncer(db, fake).run()
    assert {(m, p.split("/")[-1]) for m, p, _ in fake.requests} == {("POST", "_search")}
    assert all(p == "/wazuh-alerts-*/_search" for _, p, _ in fake.requests)
    first, second = searches(fake)[:2]
    assert first["sort"] == [{"timestamp": {"order": "asc", "unmapped_type": "date"}}, {"_id": {"order": "asc"}}]
    assert "search_after" not in first and second["search_after"] == [int((T0 + timedelta(seconds=2)).timestamp() * 1000), "doc000003"]


def test_client_refuses_anything_outside_the_read_only_allow_list():
    fake = FakeIndexer()
    resolver, registry = secrets()
    client = IndexerClient(profile().indexer, resolver.require("WAZUH_INDEXER_PASSWORD"), registry=registry,
                           transport=fake.transport)
    for method, path in (("DELETE", "/wazuh-alerts-*"), ("POST", "/wazuh-alerts-*/_delete_by_query"),
                         ("PUT", "/wazuh-alerts-x/_doc/1"), ("POST", "/.opendistro_security/_search"),
                         ("POST", "/_all/_search"), ("GET", "/_cat/indices")):
        with pytest.raises(ReadOnlyViolation):
            client.http.request_json(method, path)
    assert fake.requests == []


# ----------------------------------------------------------------------------- failures and recovery


def test_invalid_credentials_are_auth_failed_with_backoff_and_no_secret(db):
    fake = FakeIndexer(password="different")
    clock = Clock()
    result = syncer(db, fake, clock=clock).run()
    s = state(db)
    assert (result.outcome, s.status) == ("failed", "auth_failed") and "401" in s.last_error
    assert s.consecutive_failures == 1 and s.cursor_sort_json is None and s.lease_owner is None
    assert 9 <= (s.next_attempt_at - s.last_error_at).total_seconds() <= 11
    syncer(db, fake, clock=clock).run()
    s = state(db)
    assert s.consecutive_failures == 2 and 19 <= (s.next_attempt_at - s.last_error_at).total_seconds() <= 21


def test_missing_read_permission_names_the_permission_only(db):
    fake = FakeIndexer()
    fake.forbid_search = True
    syncer(db, fake).run()
    s = state(db)
    assert s.status == "auth_failed" and "indices:data/read/search" in s.last_error and "backend_roles" not in s.last_error


@pytest.mark.parametrize("failure, status, words", [
    (httpx.ReadTimeout("timed out"), "disconnected", "read timed out after 30s"),
    (httpx.ConnectTimeout("timed out"), "disconnected", "connect timed out after 5s"),
    (httpx.ConnectError("[WinError 10061] No connection could be made because the target machine actively refused it"),
     "disconnected", "connection refused"),
    (httpx.ConnectError("[Errno 11001] getaddrinfo failed"), "disconnected", "cannot be resolved"),
    (httpx.Response(503, json={"error": {"reason": "cluster_block_exception"}}), "disconnected", "HTTP 503"),
    (httpx.Response(302, headers={"location": "/app/login"}), "config_error", "Dashboard"),
    (httpx.Response(200, text="<html>Wazuh dashboard</html>", headers={"content-type": "text/html"}), "config_error",
     "not JSON"),
])
def test_failures_are_classified_and_keep_the_cursor(db, failure, status, words):
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    syncer(db, fake).run()
    cursor = state(db).cursor_sort_json
    fake.fail_next = [failure]
    result = syncer(db, fake).run()
    s = state(db)
    assert (result.outcome, s.status) == ("failed", status) and words in s.last_error
    assert s.cursor_sort_json == cursor and s.lease_owner is None


def test_tls_verification_failure_is_tls_error_with_guidance(db):
    fake = FakeIndexer()
    error = ssl.SSLCertVerificationError(1, "certificate verify failed")
    error.verify_message = "IP address mismatch, certificate is not valid for '192.168.32.144'"
    connect = httpx.ConnectError("certificate verify failed")
    connect.__cause__ = error
    fake.fail_next = [connect]
    syncer(db, fake).run()
    s = state(db)
    assert s.status == "tls_error" and "server_name" in s.last_error
    error2 = ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed certificate in certificate chain")
    error2.verify_message = "self-signed certificate in certificate chain"
    connect2 = httpx.ConnectError("x")
    connect2.__cause__ = error2
    fake.fail_next = [connect2]
    syncer(db, fake).run()
    assert "tls.ca_file" in state(db).last_error


def test_failed_page_does_not_advance_cursor_and_next_run_completes_without_duplicates(db):
    fake = FakeIndexer()
    ids = [fake.add(ssh_failure(s)) for s in range(7)]
    original = fake._search
    calls = {"n": 0}

    def flaky(pattern, body):
        calls["n"] += 1
        if calls["n"] == 2:
            raise httpx.ReadTimeout("timed out")
        return original(pattern, body)

    fake._search = flaky
    failed = syncer(db, fake).run()
    assert failed.outcome == "failed" and failed.accepted == 3
    assert (state(db).cursor_index, state(db).cursor_doc_id) == ids[2]
    with db.read() as session:
        run = session.get(IngestionRun, failed.run_id)
        assert (run.status, run.rows_accepted) == ("failed", 3)
    done = syncer(db, fake).run()
    assert done.outcome == "synced" and done.accepted == 4
    assert [(a.source_index, a.source_doc_id) for a in alerts(db)] == ids


def test_database_failure_inside_a_page_rolls_the_whole_page_back(db, monkeypatch):
    fake = FakeIndexer()
    ids = [fake.add(ssh_failure(s)) for s in range(6)]
    real = sync_module.store_new_alerts
    calls = {"n": 0}

    def store(session, records, **kwargs):
        calls["n"] += 1
        result = real(session, records, **kwargs)
        if calls["n"] == 2:
            raise RuntimeError("disk I/O error")
        return result

    monkeypatch.setattr(sync_module, "store_new_alerts", store)
    result = syncer(db, fake).run()
    assert (result.outcome, result.status, result.accepted) == ("failed", "error", 3)
    assert len(alerts(db)) == 3 and (state(db).cursor_index, state(db).cursor_doc_id) == ids[2]
    monkeypatch.setattr(sync_module, "store_new_alerts", real)
    assert syncer(db, fake).run().accepted == 3 and len(alerts(db)) == 6


def test_restart_resumes_from_persisted_cursor_with_overlap(db):
    fake = FakeIndexer()
    for s in range(4):
        fake.add(ssh_failure(s * 60))
    syncer(db, fake, owner="process-1").run()
    cursor_ms = state(db).cursor_event_ms
    fake.requests.clear()
    fake.add(ssh_failure(600))
    result = syncer(db, fake, owner="process-2").run()  # a new process: nothing in memory
    gte = searches(fake)[0]["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"]
    assert gte == cursor_ms - 300_000 and result.accepted == 1


def test_repeated_synchronization_never_duplicates(db):
    fake = FakeIndexer()
    for s in range(5):
        fake.add(ssh_failure(s))
    first = syncer(db, fake).run()
    for _ in range(3):
        again = syncer(db, fake).run()
        assert again.accepted == 0
    assert first.accepted == 5 and len(alerts(db)) == 5


def test_overlapping_runs_are_prevented_by_the_lease_and_a_dead_lease_expires(db):
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    clock = Clock()
    with db.write() as session:
        assert acquire_lease(session, "lab", "other-worker", now=clock(), lease_seconds=300)
    blocked = syncer(db, fake, clock=clock).run()
    assert blocked.outcome == "skipped_lease" and fake.requests == [] and alerts(db) == []
    clock.now += timedelta(seconds=301)
    with db.read() as session:
        status, detail = effective_status(session.get(ConnectorState, "lab"), profile(), clock())
    assert status == "disconnected" and "stopped without finishing" in detail
    assert syncer(db, fake, clock=clock).run().accepted == 1


def test_lease_lost_mid_run_commits_nothing_more(db, monkeypatch):
    fake = FakeIndexer()
    for s in range(6):
        fake.add(ssh_failure(s))
    original = fake._search
    calls = {"n": 0}

    def steal(pattern, body):
        calls["n"] += 1
        if calls["n"] == 2:
            with db.write() as session:
                session.execute(text("UPDATE connector_state SET lease_owner = 'thief'"))
        return original(pattern, body)

    fake._search = steal
    result = syncer(db, fake).run()
    assert result.outcome == "failed" and len(alerts(db)) == 3


def test_endpoint_change_keeps_cursor_and_does_not_duplicate(db, caplog):
    fake = FakeIndexer()
    for s in range(3):
        fake.add(ssh_failure(s))
    syncer(db, fake, profile(url="https://192.168.32.144:9200")).run()
    fake.add(ssh_failure(10))
    with caplog.at_level(logging.WARNING):
        result = syncer(db, fake, profile(url="https://wazuh-indexer.lab.internal:19200")).run()
    assert result.accepted == 1 and len(alerts(db)) == 4
    assert state(db).endpoint == "https://wazuh-indexer.lab.internal:19200"
    assert any("endpoint changed" in r.getMessage() for r in caplog.records)


def test_disabled_and_unconfigured_profiles_do_nothing(db):
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    disabled = profile().model_copy(update={"enabled": False})
    assert syncer(db, fake, disabled).run().outcome == "disabled"
    bare = profile().model_copy(update={"indexer": None})
    assert syncer(db, fake, bare).run().outcome == "not_configured"
    assert fake.requests == [] and state(db) is None


def test_secrets_never_reach_state_runs_or_logs(db, caplog):
    from socmation.config.logging_setup import RedactingFormatter

    fake = FakeIndexer()
    resolver, registry = secrets()
    fake.fail_next = [httpx.ConnectError(f"proxy said: bad password {PASSWORD} for user")]
    handler = logging.StreamHandler()
    formatter = RedactingFormatter(registry)
    with caplog.at_level(logging.DEBUG):
        syncer(db, fake, resolver=resolver).run()
    assert PASSWORD not in (state(db).last_error or "")
    assert all(PASSWORD not in formatter.format(r) for r in caplog.records)
    with db.read() as session:
        dump = " ".join(str(v) for row in session.execute(text("SELECT * FROM connector_state")).all() for v in row)
        dump += " ".join(str(v) for row in session.execute(text("SELECT * FROM ingestion_runs")).all() for v in row)
    assert PASSWORD not in dump and handler is not None


def test_missing_secret_is_a_configuration_error(db):
    fake = FakeIndexer()
    resolver, _ = secrets(WAZUH_INDEXER_PASSWORD="")
    result = syncer(db, fake, resolver=resolver).run()
    assert result.status == "config_error" and "SOCMATION_WAZUH_INDEXER_PASSWORD" in state(db).last_error
    assert fake.requests == []


def test_freshness_distinguishes_current_delayed_and_stale(db):
    fake = FakeIndexer()
    fake.add(ssh_failure(0))
    clock = Clock(T0 + timedelta(minutes=5))
    assert syncer(db, fake, clock=clock).run().status == "current"
    clock.now = T0 + timedelta(hours=2)
    assert syncer(db, fake, clock=clock).run().status == "delayed"
    clock.now += timedelta(minutes=10)
    with db.read() as session:
        status, detail = effective_status(session.get(ConnectorState, "lab"), profile(), clock())
    assert status == "disconnected" and "no successful synchronization" in detail
