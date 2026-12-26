"""Connector configuration, TLS trust, the optional Server API, diagnostics and the connector CLI."""

from __future__ import annotations

import io
import json
import ssl
import time
from pathlib import Path

import httpx
import pytest
import yaml
from pydantic import ValidationError
from sqlalchemy import select

from socmation.config.loader import ConfigError, load_settings, parse_settings
from socmation.config.settings import WazuhProfile
from socmation.connectors import connector_cli
from socmation.connectors.diagnostics import test_profile as run_diagnostics
from socmation.connectors.http import ConnectorError, ssl_context
from socmation.connectors.manager_api import AgentInventorySync
from socmation.connectors.sync import IndexerSync
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.persistence.models import Alert, ConnectorState, WazuhAgent
from tests.conftest import PROJECT_ROOT
from tests.m6support import PASSWORD, FakeIndexer, FakeManagerApi, manager_rootcheck, profile, secrets, ssh_failure

BASE = yaml.safe_load(Path(DEFAULT_CONFIG).read_text(encoding="utf-8"))


def with_connectors(connectors) -> dict:
    data = dict(BASE)
    data["connectors"] = connectors
    return data


def indexer(**changes) -> dict:
    return {"url": "https://wazuh-indexer.lab:9200", "username": "reader", "password_secret": "WAZUH_INDEXER_PASSWORD",
            **changes}


# ----------------------------------------------------------------------------- configuration


@pytest.mark.parametrize("url", ["https://192.168.32.144:9200", "https://wazuh-indexer.corp.example:9200",
                                 "https://[fd00::10]:9200", "https://host.docker.internal:19200"])
def test_ip_hostname_and_forwarded_endpoints_are_accepted(url):
    settings = parse_settings(with_connectors([{"id": "lab", "name": "Lab", "indexer": indexer(url=url)}]))
    assert settings.connectors[0].indexer.url == url


@pytest.mark.parametrize("changes, words", [
    ({"url": "http://wazuh:9200"}, "https"),
    ({"url": "https://reader:pw@wazuh:9200"}, "credentials"),
    ({"url": "https://wazuh:9200/wazuh-alerts-*"}, "path"),
    ({"password_secret": "Sup3r$ecret!"}, "reference name"),
    ({"password_secret": None}, "together"),
    ({"index_pattern": "*"}, "Wazuh alerts pattern"),
    ({"index_pattern": ".opendistro_security"}, "Wazuh alerts pattern"),
    ({"index_pattern": "wazuh-alerts-*,security-auditlog-*"}, "Wazuh alerts pattern"),
    ({"tls": {"verify": False, "ca_file": "certs/root-ca.pem"}}, "only when verify"),
])
def test_unsafe_or_invalid_connector_configuration_is_rejected(changes, words):
    with pytest.raises(ConfigError) as error:
        parse_settings(with_connectors([{"id": "lab", "name": "Lab", "indexer": indexer(**changes)}]))
    assert words in str(error.value)


def test_duplicate_profile_ids_and_unknown_keys_are_rejected():
    with pytest.raises(ConfigError):
        parse_settings(with_connectors([{"id": "a", "name": "A"}, {"id": "a", "name": "B"}]))
    with pytest.raises(ConfigError):
        parse_settings(with_connectors([{"id": "a", "name": "A", "indexer": indexer(password="plaintext")}]))


def test_relative_ca_file_resolves_against_project_root(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    data = with_connectors([{"id": "lab", "name": "Lab",
                             "indexer": indexer(tls={"ca_file": "certs/root-ca.pem", "server_name": "127.0.0.1"})}])
    data["models"] = dict(data["models"], directory=str(PROJECT_ROOT / "models"))
    (config_dir / "socmation.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    settings = load_settings(config_dir / "socmation.yaml")
    assert settings.connectors[0].indexer.tls.ca_file == (tmp_path / "certs" / "root-ca.pem").resolve()


def test_shipped_configuration_has_no_endpoint_or_secret_hardcoded():
    text = Path(DEFAULT_CONFIG).read_text(encoding="utf-8")
    settings = load_settings(DEFAULT_CONFIG)
    assert settings.connectors == []
    assert "192.168.32.144" not in text and PASSWORD not in text


# ----------------------------------------------------------------------------- TLS


def test_tls_verification_is_on_by_default_and_insecure_is_explicit(tmp_path):
    default = profile().indexer
    context = ssl_context(default)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    insecure = WazuhProfile.model_validate({"id": "x", "name": "x", "indexer": {
        "url": "https://h:9200", "tls": {"verify": False}}}).indexer
    context = ssl_context(insecure)
    assert context.verify_mode == ssl.CERT_NONE and not context.check_hostname
    missing = WazuhProfile.model_validate({"id": "x", "name": "x", "indexer": {
        "url": "https://h:9200", "tls": {"ca_file": str(tmp_path / "absent.pem")}}}).indexer
    with pytest.raises(ConnectorError) as error:
        ssl_context(missing)
    assert error.value.kind == "config_error"
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate", encoding="utf-8")
    broken = WazuhProfile.model_validate({"id": "x", "name": "x", "indexer": {
        "url": "https://h:9200", "tls": {"ca_file": str(bad)}}}).indexer
    with pytest.raises(ConnectorError):
        ssl_context(broken)


def test_server_name_is_sent_for_certificate_verification(db):
    seen = []
    fake = FakeIndexer()

    def handler(request):
        seen.append(request.extensions.get("sni_hostname"))
        return fake.handle(request)

    tunneled = profile(url="https://host.docker.internal:19200", tls={"server_name": "127.0.0.1"})
    resolver, registry = secrets()
    IndexerSync(db, tunneled, secrets=resolver, registry=registry, transport=httpx.MockTransport(handler)).run()
    assert seen and set(seen) == {"127.0.0.1"}


def test_insecure_mode_is_recorded_and_warned(db, caplog):
    fake = FakeIndexer()
    insecure = WazuhProfile.model_validate({"id": "lab", "name": "Lab", "indexer": {
        "url": "https://h:9200", "username": "socmation_reader", "password_secret": "WAZUH_INDEXER_PASSWORD",
        "tls": {"verify": False}}})
    resolver, registry = secrets()
    IndexerSync(db, insecure, secrets=resolver, registry=registry, transport=fake.transport).run()
    with db.read() as session:
        assert session.get(ConnectorState, "lab").tls_insecure is True
    assert any("DISABLED" in r.getMessage() for r in caplog.records)


def test_unreachable_endpoint_with_a_real_socket_is_disconnected(db):
    prof = profile(url="https://127.0.0.1:9", connect_timeout_seconds=2)
    resolver, registry = secrets()
    started = time.monotonic()
    result = IndexerSync(db, prof, secrets=resolver, registry=registry).run()
    assert result.status == "disconnected" and time.monotonic() - started < 15


# ----------------------------------------------------------------------------- optional Server API


def api_profile(**changes):
    data = profile().model_dump(mode="json")
    data["manager_api"] = {"url": "https://wazuh-manager.lab:55000", "username": "socmation_api",
                           "password_secret": "WAZUH_API_PASSWORD", "page_size": 2, **changes}
    return WazuhProfile.model_validate(data)


def test_inventory_with_no_enrolled_agents_is_valid(db):
    api = FakeManagerApi()
    resolver, registry = secrets()
    result = AgentInventorySync(db, api_profile(), secrets=resolver, registry=registry,
                                transport=httpx.MockTransport(api.handle)).run()
    assert result.status == "connected" and "no agents enrolled yet" in result.detail
    assert {m for m, _ in api.requests} <= {"POST", "GET"}
    assert {p for _, p in api.requests} == {"/security/user/authenticate", "/agents"}
    assert api.token in registry.values_longest_first()


def test_inventory_pages_and_marks_removed_agents(db):
    agents = [{"id": f"{n:03d}", "name": f"host{n}", "ip": f"10.0.0.{n}", "status": "active"} for n in range(5)]
    api = FakeManagerApi(agents)
    resolver, registry = secrets()
    sync = AgentInventorySync(db, api_profile(), secrets=resolver, registry=registry, transport=httpx.MockTransport(api.handle))
    assert sync.run().agents == 5
    api.agents = agents[:3]
    sync.run()
    with db.read() as session:
        rows = {a.agent_id: a.in_inventory for a in session.execute(select(WazuhAgent)).scalars()}
    assert rows == {"000": True, "001": True, "002": True, "003": False, "004": False}


def test_server_api_failure_never_blocks_alert_ingestion(db):
    api = FakeManagerApi(password="other")
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    resolver, registry = secrets()
    prof = api_profile()
    inventory = AgentInventorySync(db, prof, secrets=resolver, registry=registry, transport=httpx.MockTransport(api.handle)).run()
    result = IndexerSync(db, prof, secrets=resolver, registry=registry, transport=fake.transport).run()
    assert inventory.status == "auth_failed" and result.accepted == 1
    with db.read() as session:
        state = session.get(ConnectorState, "lab")
        assert (state.manager_status, state.status) == ("auth_failed", "current" if result.status == "current" else result.status)


def test_server_api_is_optional():
    assert profile().manager_api is None
    disabled = api_profile(enabled=False)
    assert disabled.manager_api.enabled is False


# ----------------------------------------------------------------------------- diagnostics and CLI


def test_diagnostics_distinguish_connected_without_alerts_from_verified_telemetry():
    fake = FakeIndexer()
    resolver, registry = secrets()
    empty = run_diagnostics(profile(), secrets=resolver, registry=registry, transport=fake.transport, probe_network=False)
    assert empty.verdict == "connected; telemetry not yet verified (no alerts)" and not empty.failed
    fake.add(manager_rootcheck(1))
    full = run_diagnostics(profile(), secrets=resolver, registry=registry, transport=fake.transport, probe_network=False)
    assert full.verdict == "telemetry verified" and "timestamp" in full.field_types
    names = [s.name for s in full.steps]
    assert "normalization" in names and "sorted query" in names
    bad = FakeIndexer(password="nope")
    denied = run_diagnostics(profile(), secrets=resolver, registry=registry, transport=bad.transport, probe_network=False)
    assert denied.verdict == "authentication failed" and denied.failed


def test_diagnostics_flag_administrative_roles():
    fake = FakeIndexer(roles=["all_access"])
    resolver, registry = secrets()
    report = run_diagnostics(profile(), secrets=resolver, registry=registry, transport=fake.transport, probe_network=False)
    assert any(s.name == "least privilege" and s.result == "warn" for s in report.steps)


# Live Wazuh answer for an account that may search but not read mappings: HTTP 404 with an empty JSON object.
MAPPING_404 = httpx.Response(404, json={})
MAPPING_403 = httpx.Response(403, json={"error": {"root_cause": [{"reason": (
    "no permissions for [indices:admin/mappings/fields/get] and User [name=socmation_reader, backend_roles=[]]")}]}})


def mapping_refused(fake: FakeIndexer, response: httpx.Response) -> httpx.MockTransport:
    """The fake Indexer, except that field-mapping requests get ``response``; every request is still recorded."""
    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and "/_mapping/field/" in request.url.path:
            fake.requests.append((request.method, request.url.path, None))
            return httpx.Response(response.status_code, content=response.content, headers=response.headers)
        return fake.handle(request)
    return httpx.MockTransport(handle)


@pytest.mark.parametrize("response, shown", [(MAPPING_404, "HTTP 404"), (MAPPING_403, "HTTP 403")])
def test_diagnostics_continue_when_field_mappings_are_not_readable(response, shown):
    fake = FakeIndexer()
    fake.add(manager_rootcheck(1))
    resolver, registry = secrets()
    report = run_diagnostics(profile(), secrets=resolver, registry=registry, transport=mapping_refused(fake, response),
                             probe_network=False)
    steps = {s.name: s for s in report.steps}
    assert steps["field mappings"].result == "warn" and shown in steps["field mappings"].message
    assert "indices:admin/mappings/fields/get*" in steps["field mappings"].message
    # only the mapping-dependent checks are skipped
    assert "alert indices" not in steps and report.field_types == {}
    # the search, count, normalization and freshness checks still ran and succeeded
    assert steps["alert count"].result == "ok" and "1 alert documents" in steps["alert count"].message
    assert steps["sorted query"].result == "ok" and steps["normalization"].result == "ok"
    assert "freshness" in steps
    assert report.verdict == "telemetry verified" and not report.failed
    assert sum(1 for m, p, _ in fake.requests if "/_mapping/field/" in p) == 1
    assert {m for m, _, _ in fake.requests} <= {"GET", "POST"}
    assert all(p.endswith("/_search") for m, p, _ in fake.requests if m == "POST")


def test_diagnostics_still_fail_on_search_errors_after_a_mapping_warning():
    fake = FakeIndexer()
    fake.add(manager_rootcheck(1))
    fake.forbid_search = True
    resolver, registry = secrets()
    report = run_diagnostics(profile(), secrets=resolver, registry=registry, transport=mapping_refused(fake, MAPPING_404),
                             probe_network=False)
    steps = {s.name: s for s in report.steps}
    assert steps["field mappings"].result == "warn"
    assert steps["Indexer"].result == "fail" and "HTTP 403" in steps["Indexer"].message
    assert report.failed and report.verdict == "authentication failed"


def test_diagnostics_with_no_alerts_and_unreadable_mappings_are_not_verified():
    fake = FakeIndexer()
    resolver, registry = secrets()
    report = run_diagnostics(profile(), secrets=resolver, registry=registry, transport=mapping_refused(fake, MAPPING_404),
                             probe_network=False)
    assert report.verdict == "connected; telemetry not yet verified (no alerts)" and not report.failed


def test_cli_test_exits_zero_and_shows_the_mapping_warning(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", PASSWORD)
    fake = FakeIndexer()
    fake.add(manager_rootcheck(1))
    config = _config_with(tmp_path, db.path, [profile().model_dump(mode="json")])
    out = io.StringIO()
    assert connector_cli.main(["test", "--config", str(config)], out=out, transport=mapping_refused(fake, MAPPING_404)) == 0
    text = out.getvalue()
    assert "[warn] field mappings: not readable" in text and "HTTP 404" in text
    assert "[ok  ] sorted query" in text and "verdict: telemetry verified" in text
    assert "field mappings: timestamp=" not in text and PASSWORD not in text


def _config_with(tmp_path, db_path, connectors):
    config_dir = tmp_path / "config"
    config_dir.mkdir(exist_ok=True)
    data = with_connectors(connectors)
    data["models"] = dict(data["models"], directory=str(PROJECT_ROOT / "models"))
    data["database"] = dict(data.get("database", {}), path=str(db_path))
    path = config_dir / "socmation.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_cli_sync_and_status_never_print_secrets(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", PASSWORD)
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    config = _config_with(tmp_path, db.path, [profile().model_dump(mode="json")])
    out = io.StringIO()
    assert connector_cli.main(["sync", "--config", str(config)], out=out, transport=fake.transport) == 0
    out2 = io.StringIO()
    assert connector_cli.main(["status", "--config", str(config)], out=out2) == 0
    text = out.getvalue() + out2.getvalue()
    assert "new 1" in out.getvalue() and "profile lab" in out2.getvalue()
    assert PASSWORD not in text and "status" in out2.getvalue()
    with db.read() as session:
        assert len(session.execute(select(Alert)).scalars().all()) == 1


def test_cli_status_without_profiles_is_not_configured(tmp_path, db):
    config = _config_with(tmp_path, db.path, [])
    out = io.StringIO()
    assert connector_cli.main(["status", "--config", str(config)], out=out) == 0
    assert "not_configured" in out.getvalue()
    assert json.dumps({}) == "{}"
