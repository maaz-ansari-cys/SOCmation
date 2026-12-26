"""Worker: Indexer -> existing pipeline end to end on mocked HTTP, restart, config reload, back-off scheduling."""

from __future__ import annotations

import io
import os
import time
from datetime import timedelta

import yaml
from sqlalchemy import func, select

from socmation import worker as worker_module
from socmation.persistence.models import (
    Alert,
    AlertAssessment,
    AlertProcessing,
    Case,
    CaseEvaluation,
    ConnectorState,
    DomainEvent,
)
from socmation.worker import Worker
from tests.connectors.test_config_tls_manager import _config_with
from tests.m6support import PASSWORD, T0, FakeIndexer, manager_rootcheck, profile, ssh_failure


class Clock:
    def __init__(self) -> None:
        self.now = T0 + timedelta(minutes=10)

    def __call__(self):
        self.now += timedelta(milliseconds=1)
        return self.now


def count(db, model, *where):
    with db.read() as session:
        return session.scalar(select(func.count()).select_from(model).where(*where))


def brute_force(fake, n=12):
    for s in range(n):
        alert = ssh_failure(s * 5)
        alert["rule"].update({"id": "5763", "level": 10, "description": "sshd: brute force trying to get access to the system. Authentication failed.",
                              "groups": ["syslog", "sshd", "authentication_failures"]})
        fake.add(alert)
    fake.add(manager_rootcheck(70))


def test_worker_feeds_live_alerts_through_the_existing_pipeline(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", PASSWORD)
    fake = FakeIndexer()
    brute_force(fake)
    config = _config_with(tmp_path, db.path, [profile(page_size=5).model_dump(mode="json")])
    clock = Clock()
    worker = Worker(config, clock=clock, transport=fake.transport)
    try:
        summary = worker.tick(force=True)
    finally:
        worker.close()
    result = summary["connectors"]["lab"]
    assert (result.outcome, result.accepted) == ("synced", 13)
    total = count(db, Alert)
    assert total == 13
    assert count(db, AlertProcessing) == 13 and count(db, AlertAssessment) == 13 and count(db, CaseEvaluation) == 13
    assert summary["pipeline"]["assessed"] == 13
    assert count(db, Case) >= 1 and count(db, DomainEvent, DomainEvent.processed_at.is_(None)) == 0
    with db.read() as session:
        assert session.execute(select(Case.created_by)).scalars().first() == "system:case_engine"


def test_restart_and_repeated_ticks_never_reprocess(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", PASSWORD)
    fake = FakeIndexer()
    for s in range(4):
        fake.add(ssh_failure(s))
    config = _config_with(tmp_path, db.path, [profile().model_dump(mode="json")])
    for _ in range(2):  # two separate worker processes, one after the other
        worker = Worker(config, clock=Clock(), transport=fake.transport, run_pipeline=False)
        try:
            worker.tick(force=True)
        finally:
            worker.close()
    assert count(db, Alert) == 4
    fake.add(ssh_failure(30))
    worker = Worker(config, clock=Clock(), transport=fake.transport, run_pipeline=False)
    try:
        assert worker.tick(force=True)["connectors"]["lab"].accepted == 1
    finally:
        worker.close()
    assert count(db, Alert) == 5


def test_backoff_schedule_is_respected_without_force(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", "wrong")
    fake = FakeIndexer()
    config = _config_with(tmp_path, db.path, [profile().model_dump(mode="json")])
    clock = Clock()
    worker = Worker(config, clock=clock, transport=fake.transport, run_pipeline=False)
    try:
        assert worker.tick()["connectors"]["lab"].status == "auth_failed"
        requests = len(fake.requests)
        assert "lab" not in worker.tick()["connectors"]  # inside the back-off window: no request
        assert len(fake.requests) == requests
        clock.now += timedelta(seconds=11)
        assert worker.tick()["connectors"]["lab"].status == "auth_failed"
    finally:
        worker.close()
    with db.read() as session:
        assert session.get(ConnectorState, "lab").consecutive_failures == 2


def test_changed_configuration_is_reloaded_without_restart(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", PASSWORD)
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    config = _config_with(tmp_path, db.path, [profile(url="https://192.168.32.144:9200").model_dump(mode="json")])
    worker = Worker(config, clock=Clock(), transport=fake.transport, run_pipeline=False)
    try:
        worker.tick(force=True)
        data = yaml.safe_load(config.read_text(encoding="utf-8"))
        data["connectors"][0]["indexer"]["url"] = "https://wazuh-indexer.lab:19200"
        config.write_text(yaml.safe_dump(data), encoding="utf-8")
        os.utime(config, (time.time() + 5, time.time() + 5))
        worker.reload_if_changed()
        fake.add(ssh_failure(2))
        assert worker.tick(force=True)["connectors"]["lab"].accepted == 1
        config.write_text("models: [not valid", encoding="utf-8")
        os.utime(config, (time.time() + 10, time.time() + 10))
        worker.reload_if_changed()  # invalid: previous configuration kept
        assert worker.settings.connectors[0].indexer.url == "https://wazuh-indexer.lab:19200"
    finally:
        worker.close()
    with db.read() as session:
        assert session.get(ConnectorState, "lab").endpoint == "https://wazuh-indexer.lab:19200"


def test_worker_cli_once_reports_and_exits(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", PASSWORD)
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    config = _config_with(tmp_path, db.path, [profile().model_dump(mode="json")])
    real = worker_module.Worker

    class Mocked(real):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, transport=fake.transport, **kwargs)

    monkeypatch.setattr(worker_module, "Worker", Mocked)
    out = io.StringIO()
    assert worker_module.main(["--config", str(config), "--once", "--no-pipeline"], out=out) == 0
    assert "lab: synced" in out.getvalue() and PASSWORD not in out.getvalue()
