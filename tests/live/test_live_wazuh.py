"""Live Wazuh Indexer verification (M6 task 31). Skipped unless SOCMATION_LIVE is set.

Run natively on Windows once the Indexer is reachable (for example through the SSH tunnel):

    $env:SOCMATION_LIVE = "1"
    $env:SOCMATION_LIVE_URL = "https://127.0.0.1:19200"          # optional: overrides the profile URL
    $env:SOCMATION_WAZUH_INDEXER_PASSWORD = "<reader password>"
    .venv\\Scripts\\python.exe -m pytest tests/live -v -s -p no:cacheprovider

Optional: SOCMATION_LIVE_CONFIG (default config/socmation.yaml), SOCMATION_LIVE_PROFILE (default: first
profile), SOCMATION_LIVE_LOOKBACK_HOURS (retrieval window, default 24).

* Only read requests reach Wazuh: the connector's allow-list, plus one GET on the security index that must be
  refused (403).
* Every test writes to a temporary database, never to data/socmation.db.
* Nothing is fabricated: with no alerts in the window, the retrieval tests are skipped and telemetry is NOT
  verified.
* ``SOCMATION_LIVE=mock`` runs the same logic against the in-process fake Indexer, as a self-check of this
  file. TLS and network tests are skipped in that mode.
* Late-arrival limitation (not tested here): an alert indexed more than ``overlap_seconds`` behind the cursor
  is not retrieved automatically.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import func, select

from socmation.config.loader import load_settings
from socmation.config.secrets import RedactionRegistry, SecretResolver, default_resolver
from socmation.config.settings import TlsConfig, WazuhProfile
from socmation.connectors.diagnostics import ADMIN_ROLES
from socmation.connectors.http import Allowed, ConnectorError, GuardedClient, basic_auth, resolve_password, ssl_context
from socmation.connectors.indexer import IndexerClient
from socmation.connectors.state import effective_status
from socmation.connectors.sync import IndexerSync, hit_to_record
from socmation.persistence.database import Database
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.persistence.models import Alert, ConnectorState
from socmation.persistence.types import utc_now
from tests.dbsupport import make_database

MODE = os.environ.get("SOCMATION_LIVE", "")
LIVE = MODE == "1"
LOOKBACK = int(os.environ.get("SOCMATION_LIVE_LOOKBACK_HOURS", "24"))
pytestmark = pytest.mark.skipif(MODE not in ("1", "mock"), reason="live Wazuh tests: set SOCMATION_LIVE=1")
real_only = pytest.mark.skipif(not LIVE, reason="needs the real Indexer (TLS and network behaviour)")
NO_ALERTS = "connected and authorized, but no alerts in the window: telemetry NOT verified"


@dataclass
class Env:
    profile: WazuhProfile
    secrets: SecretResolver
    registry: RedactionRegistry
    fake: object | None


@pytest.fixture(scope="module")
def env() -> Env:
    if LIVE:
        settings = load_settings(Path(os.environ.get("SOCMATION_LIVE_CONFIG", DEFAULT_CONFIG)))
        wanted = os.environ.get("SOCMATION_LIVE_PROFILE")
        profiles = [p for p in settings.connectors if wanted in (None, p.id) and p.indexer is not None]
        if not profiles:
            pytest.fail("no connector profile with an indexer section is configured")
        profile = profiles[0]
        if os.environ.get("SOCMATION_LIVE_URL"):
            url = os.environ["SOCMATION_LIVE_URL"].rstrip("/")
            profile = profile.model_copy(update={"indexer": profile.indexer.model_copy(update={"url": url})})
        registry = RedactionRegistry()
        return Env(profile, default_resolver(registry), registry, None)
    from tests.m6support import T0, FakeIndexer, profile, secrets, ssh_failure

    fake = FakeIndexer()
    recent = (utc_now() - T0).total_seconds() - 600  # inside the lookback window, ten minutes ago
    for n in range(23):
        fake.add(ssh_failure(recent + n // 3))  # groups of equal timestamps
    resolver, registry = secrets()
    return Env(profile(), resolver, registry, fake)


class Wire(httpx.BaseTransport):
    """Real HTTPS (or the fake in mock mode). Records search bodies; can inject one failure."""

    def __init__(self, env: Env, config, *, fail_on_search: int | None = None) -> None:
        self.inner = env.fake.transport if env.fake is not None else httpx.HTTPTransport(verify=ssl_context(config), retries=0)
        self.bodies: list[dict] = []
        self.fail_on = fail_on_search

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/_search"):
            self.bodies.append(json.loads(request.content or b"{}"))
            if self.fail_on == len(self.bodies):
                raise httpx.ReadTimeout("injected by the live test", request=request)
        return self.inner.handle_request(request)

    def close(self) -> None:
        self.inner.close()


class _Static:
    def __init__(self, value: str) -> None:
        self.value = value

    def get(self, name: str) -> SecretStr:
        return SecretStr(self.value)


def variant(env: Env, **indexer_changes) -> WazuhProfile:
    indexer = env.profile.indexer.model_copy(update={"initial_lookback_hours": LOOKBACK, **indexer_changes})
    return env.profile.model_copy(update={"indexer": indexer})


def password(env: Env, config):
    return resolve_password(config, env.secrets)


def authinfo(env: Env, config, secret) -> dict:
    with IndexerClient(config, secret, registry=env.registry, transport=Wire(env, config) if env.fake else None) as c:
        return c.authinfo()


def sync(db, env: Env, prof: WazuhProfile, *, wire: Wire | None = None, secrets: SecretResolver | None = None,
         owner: str | None = None):
    return IndexerSync(db, prof, secrets=secrets or env.secrets, registry=env.registry,
                       transport=wire or Wire(env, prof.indexer), owner=owner or f"live-{uuid.uuid4().hex[:6]}").run()


def state(db, profile_id: str) -> ConnectorState:
    with db.read() as session:
        return session.get(ConnectorState, profile_id)


def stored(db) -> list[tuple[str, str]]:
    with db.read() as session:
        return [tuple(r) for r in session.execute(select(Alert.source_index, Alert.source_doc_id)).all()]


def window_hits(env: Env, prof: WazuhProfile, cap: int = 20_000) -> list:
    """Every alert in the window, listed independently of the connector (search_after, 500 per page)."""
    config = prof.indexer
    gte = int((utc_now() - timedelta(hours=LOOKBACK)).timestamp() * 1000)
    hits, after = [], None
    with IndexerClient(config, password(env, config), registry=env.registry, transport=Wire(env, config)) as client:
        while len(hits) < cap:
            page = client.page(gte_ms=gte, size=500, search_after=after)
            hits += page
            if len(page) < 500:
                break
            after = page[-1].sort
    return hits


# ----------------------------------------------------------------------------- TLS


@real_only
def test_tls_is_verified_with_the_configured_trust(env):
    config = env.profile.indexer
    assert config.tls.verify, "tls.verify is false: live validation requires certificate verification"
    secret = password(env, config)
    assert authinfo(env, config, secret).get("user_name") == config.username
    if config.tls.ca_file is not None:
        public_only = config.model_copy(update={"tls": TlsConfig()})
        with pytest.raises(ConnectorError) as error:
            authinfo(env, public_only, secret)
        assert error.value.kind == "tls_error", error.value.message
    wrong_name = config.model_copy(update={"tls": config.tls.model_copy(update={"server_name": "socmation-wrong.invalid"})})
    with pytest.raises(ConnectorError) as error:
        authinfo(env, wrong_name, secret)
    assert error.value.kind == "tls_error" and "does not name this host" in error.value.message


# ----------------------------------------------------------------------------- authentication and privilege


def test_authentication_and_least_privilege(env):
    config = env.profile.indexer
    info = authinfo(env, config, password(env, config))
    roles = set(info.get("roles") or []) | set(info.get("backend_roles") or [])
    print(f"authenticated as {info.get('user_name')}; roles {sorted(roles)}")
    assert info.get("user_name") == config.username
    assert not roles & ADMIN_ROLES, f"administrative roles {sorted(roles & ADMIN_ROLES)}: use a read-only account"
    with pytest.raises(ConnectorError) as error:
        authinfo(env, config, SecretStr(f"wrong-{uuid.uuid4().hex}"))
    assert error.value.kind == "auth_failed" and "401" in error.value.message


@real_only
def test_account_cannot_read_other_indices(env):
    config = env.profile.indexer
    probe = GuardedClient(config, allowed=[Allowed("GET", lambda p: p == "/.opendistro_security/_search")],
                          registry=env.registry, auth=basic_auth(config, password(env, config)))
    with probe, pytest.raises(ConnectorError) as error:
        probe.request_json("GET", "/.opendistro_security/_search", params={"size": "0"})
    assert error.value.kind == "auth_failed" and "403" in error.value.message, error.value.message


# ----------------------------------------------------------------------------- retrieval and mappings


def test_alert_retrieval_mappings_and_normalization(env):
    config = env.profile.indexer
    with IndexerClient(config, password(env, config), registry=env.registry, transport=Wire(env, config)) as client:
        mappings = client.field_mappings()
        total = client.count()
        oldest = client.page(gte_ms=0, size=5, search_after=None)
    types: dict[str, set[str]] = {}
    for fields in mappings.values():
        for name, kind in fields.items():
            types.setdefault(name, set()).add(kind)
    print(f"indices {sorted(mappings)}; {total} alert documents readable")
    print("field mappings:", {k: sorted(v) for k, v in sorted(types.items())})
    if not oldest:
        pytest.skip(NO_ALERTS)
    assert types.get(config.time_field) == {"date"}, f"{config.time_field} is mapped as {types.get(config.time_field)}"
    for hit in oldest:
        record = hit_to_record(hit)
        assert hasattr(record, "alert"), f"{hit.index}/{hit.doc_id} has no usable _source"
        alert = record.alert
        assert json.loads(alert.raw_record) == hit.source
        assert (alert.source_system, alert.source_index, alert.source_doc_id) == ("wazuh", hit.index, hit.doc_id)
        assert alert.event_timestamp is not None
        print(f"{hit.index}/{hit.doc_id}: rule {alert.rule_id} level {alert.rule_level} agent {alert.agent_id} "
              f"decoder {alert.decoder} protocol {alert.protocol}; issues {[i.code for i in alert.issues]}")


# ----------------------------------------------------------------------------- pagination


def test_pagination_retrieves_every_alert_in_the_window(env, tmp_path):
    listing = window_hits(env, variant(env))
    if not listing:
        pytest.skip(NO_ALERTS)
    page = max(1, min(100, len(listing) // 4))
    prof = variant(env, page_size=page, max_pages_per_cycle=2)
    db = make_database(tmp_path / "pagination.db")
    try:
        wire, runs = Wire(env, prof.indexer), 0
        while True:
            result = sync(db, env, prof, wire=wire)
            assert result.outcome == "synced", result.detail
            runs += 1
            if not result.backlog:
                break
            assert runs <= len(listing) + 5, "synchronization does not converge"
        first_gte = wire.bodies[0]["query"]["bool"]["filter"][0]["range"][prof.indexer.time_field]["gte"]
        cursor = tuple(json.loads(state(db, prof.id).cursor_sort_json))
        rows = stored(db)
        expected = {(h.index, h.doc_id) for h in listing if h.sort[0] >= first_gte and tuple(h.sort) <= cursor}
        print(f"{len(listing)} alerts in the window; page size {page}; {runs} runs; {len(rows)} stored")
        assert len(rows) == len(set(rows))
        assert expected <= set(rows), f"{len(expected - set(rows))} alerts in the window were not stored"
        assert runs >= 2 or len(listing) <= 2 * page
    finally:
        db.dispose()


# ----------------------------------------------------------------------------- checkpoint and restart


def test_checkpoint_persists_and_a_new_process_resumes(env, tmp_path):
    prof = variant(env)
    path = tmp_path / "resume.db"
    db = make_database(path)
    assert sync(db, env, prof).outcome == "synced"
    first = state(db, prof.id)
    db.dispose()
    if first.cursor_sort_json is None:
        pytest.skip(NO_ALERTS)
    reopened = Database(path)  # a new process: nothing in memory
    try:
        wire = Wire(env, prof.indexer)
        result = sync(reopened, env, prof, wire=wire, owner="second-process")
        assert result.outcome == "synced", result.detail
        gte = wire.bodies[0]["query"]["bool"]["filter"][0]["range"][prof.indexer.time_field]["gte"]
        assert gte == first.cursor_event_ms - prof.indexer.overlap_seconds * 1000
        assert result.replayed >= 1  # the cursor alert itself lies inside the overlap
        after = state(reopened, prof.id)
        assert tuple(json.loads(after.cursor_sort_json)) >= tuple(json.loads(first.cursor_sort_json))
        rows = stored(reopened)
        assert len(rows) == len(set(rows))
        status, detail = effective_status(after, prof, utc_now())
        later = utc_now() + timedelta(seconds=4 * prof.poll_interval_seconds + 300)
        print(f"status now {status} ({detail}); after a stopped worker: {effective_status(after, prof, later)[0]}")
        assert status in ("current", "delayed")
        assert effective_status(after, prof, later)[0] == "disconnected"  # stale data is never shown as live
    finally:
        reopened.dispose()


# ----------------------------------------------------------------------------- failure and recovery


def test_failures_keep_the_cursor_and_recovery_completes(env, tmp_path):
    listing = window_hits(env, variant(env))
    if len(listing) < 2:
        pytest.skip(NO_ALERTS if not listing else "needs at least two alerts in the window")
    page = max(1, min(100, len(listing) // 4))
    prof = variant(env, page_size=page)
    db = make_database(tmp_path / "recovery.db")
    try:
        interrupted = sync(db, env, prof, wire=Wire(env, prof.indexer, fail_on_search=2))
        assert (interrupted.outcome, interrupted.status) == ("failed", "disconnected")
        assert interrupted.accepted == len(stored(db)) == page
        committed = state(db, prof.id).cursor_sort_json

        wrong = SecretResolver([_Static(f"wrong-{uuid.uuid4().hex}")], env.registry)
        denied = sync(db, env, prof, secrets=wrong)
        s = state(db, prof.id)
        assert (denied.status, s.cursor_sort_json, s.consecutive_failures) == ("auth_failed", committed, 2)
        assert s.next_attempt_at > s.last_error_at

        recovered = sync(db, env, prof)
        assert recovered.outcome == "synced", recovered.detail
        rows = stored(db)
        assert len(rows) == len(set(rows)) and len(rows) >= min(len(listing), page + 1)
        assert state(db, prof.id).consecutive_failures == 0
        print(f"interrupted after {page} alerts; recovered to {len(rows)} stored, no duplicates")
    finally:
        db.dispose()


@real_only
def test_unreachable_endpoint_is_disconnected_and_keeps_the_cursor(env, tmp_path):
    prof = variant(env)
    db = make_database(tmp_path / "unreachable.db")
    try:
        sync(db, env, prof)
        before = state(db, prof.id).cursor_sort_json
        host = prof.indexer.url.split("://", 1)[1].rsplit(":", 1)[0]
        closed = variant(env, url=f"https://{host}:9", connect_timeout_seconds=3)
        result = IndexerSync(db, closed, secrets=env.secrets, registry=env.registry).run()
        assert result.status == "disconnected", result.detail
        assert state(db, prof.id).cursor_sort_json == before
    finally:
        db.dispose()
