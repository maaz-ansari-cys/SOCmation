"""Connection test for one profile (M6). Read-only; prints no secret.

Each step reports ``ok``, ``warn``, ``fail`` or ``skip``. The steps separate
what is often confused: name resolution, TCP reachability, TLS trust,
authentication, index read permission, sorting support, and whether real alerts
exist. TCP reachability alone is never reported as working ingestion: the
verdict is ``telemetry verified`` only when an alert document was read and
normalized.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from socmation.config.secrets import RedactionRegistry, SecretResolver
from socmation.config.settings import HttpEndpointConfig, WazuhProfile
from socmation.connectors.http import ConnectorError, resolve_password
from socmation.connectors.indexer import IndexerClient
from socmation.connectors.manager_api import ManagerApiClient
from socmation.connectors.state import freshness, human_age
from socmation.connectors.sync import hit_to_record
from socmation.persistence.types import utc_now

ADMIN_ROLES = {"all_access", "security_manager", "admin", "kibana_server", "manage_snapshots"}
CORE_FIELDS = ("timestamp", "rule.id", "rule.level", "rule.description", "rule.groups", "decoder.name", "agent.id")


@dataclass
class Step:
    name: str
    result: str
    message: str


@dataclass
class Report:
    profile_id: str
    steps: list[Step] = field(default_factory=list)
    verdict: str = "not tested"
    field_types: dict[str, list[str]] = field(default_factory=dict)

    def add(self, name: str, result: str, message: str) -> None:
        self.steps.append(Step(name, result, message))

    @property
    def failed(self) -> bool:
        return any(s.result == "fail" for s in self.steps)


def in_container() -> bool:
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def _network_steps(report: Report, prefix: str, endpoint: HttpEndpointConfig) -> bool:
    parts = urlsplit(endpoint.url)
    host, port = parts.hostname, parts.port or 443
    if host in ("localhost", "127.0.0.1", "::1") and in_container():
        report.add(f"{prefix} address", "warn", f"{host} inside a container is the container itself, not the Windows "
                   "host or the Wazuh VM; use the VM address, a forwarded port on host.docker.internal, or a container name")
    try:
        addresses = sorted({info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except socket.gaierror as exc:
        report.add(f"{prefix} DNS", "fail", f"cannot resolve {host}: {exc.strerror or exc}")
        return False
    report.add(f"{prefix} DNS", "ok", f"{host} -> {', '.join(addresses)}")
    try:
        with socket.create_connection((host, port), timeout=endpoint.connect_timeout_seconds):
            pass
    except OSError as exc:
        report.add(f"{prefix} TCP", "fail", f"{host}:{port} not reachable ({exc.strerror or type(exc).__name__}); "
                   "check that the service listens on a reachable interface, the firewall, and the VM network route")
        return False
    report.add(f"{prefix} TCP", "ok", f"{host}:{port} accepts connections (reachability only; not yet authenticated)")
    return True


def test_profile(
    profile: WazuhProfile, *, secrets: SecretResolver, registry: RedactionRegistry, transport=None,
    probe_network: bool = True, clock: Callable[[], datetime] = utc_now,
) -> Report:
    report = Report(profile.id)
    config = profile.indexer
    if config is None:
        report.add("configuration", "fail", "no Indexer endpoint configured for this profile")
        report.verdict = "not configured"
        return report
    if not profile.enabled:
        report.add("configuration", "warn", "profile is disabled; the worker will not synchronize it")
    if not config.tls.verify:
        report.add("TLS", "warn", "certificate verification is DISABLED (tls.verify: false); use only for local testing")
    elif config.tls.ca_file is None:
        report.add("TLS", "warn", "no tls.ca_file: only public CAs are trusted; a Wazuh self-signed CA will fail")
    try:
        password = resolve_password(config, secrets)
    except ConnectorError as error:
        report.add("credentials", "fail", error.message)
        report.verdict = "configuration error"
        return report
    report.add("credentials", "ok" if password else "warn",
               "password secret resolved (value not shown)" if password else "no credentials configured")
    if probe_network and not _network_steps(report, "Indexer", config):
        report.verdict = "unreachable"
        return report

    try:
        with IndexerClient(config, password, registry=registry, transport=transport) as client:
            info = client.authinfo()
            roles = sorted(set(info.get("roles", []) or []) | set(info.get("backend_roles", []) or []))
            report.add("TLS + authentication", "ok", f"authenticated as {info.get('user_name', '?')}; roles {roles}")
            risky = sorted(ADMIN_ROLES.intersection(roles))
            if risky:
                report.add("least privilege", "warn", f"account has administrative roles {risky}; "
                           "use a dedicated read-only account (docs/wazuh-least-privilege.md)")
            try:
                cluster = client.cluster_info()
                version = cluster.get("version", {}).get("number", "?")
                report.add("cluster", "ok", f"{cluster.get('cluster_name', '?')}, version {version}")
            except ConnectorError as error:
                report.add("cluster", "skip", f"cluster information not readable ({error.message}); not required")
            # Field mappings are an optional diagnostic: alert searches do not use them. A least-privilege account
            # may be allowed to search but not to read mappings (OpenSearch then answers HTTP 404 with {}), so a
            # failure here is a warning and only the mapping-dependent checks are skipped.
            try:
                mappings = client.field_mappings()
            except ConnectorError as error:
                mappings = None
                report.add("field mappings", "warn", f"not readable ({error.message}); alert-index and field-type "
                           "checks skipped. Alert searches do not need mappings; the account may lack "
                           f"indices:admin/mappings/fields/get* on {config.index_pattern}")
            indices = sorted(mappings or {})
            if mappings is None:
                pass  # mapping-dependent checks skipped; the warning is recorded above
            elif not indices:
                report.add("alert indices", "warn", f"no index matches {config.index_pattern}; no alerts have been indexed")
            else:
                shown = ", ".join(indices[:3]) + (f" ... ({len(indices)} total)" if len(indices) > 3 else "")
                report.add("alert indices", "ok", shown)
                types: dict[str, set[str]] = {}
                for fields in mappings.values():
                    for name, kind in fields.items():
                        types.setdefault(name, set()).add(kind)
                report.field_types = {k: sorted(v) for k, v in sorted(types.items())}
                missing = [f for f in CORE_FIELDS if f not in types]
                if config.time_field not in types:
                    report.add("field mappings", "fail", f"time field {config.time_field!r} is not mapped in the alert indices")
                elif missing:
                    report.add("field mappings", "warn", f"fields not mapped in any alert index: {missing}")
                else:
                    report.add("field mappings", "ok", f"core fields mapped; {config.time_field} is "
                               f"{','.join(types[config.time_field])}")
            total = client.count()
            report.add("alert count", "ok", f"{total} alert documents readable")
            page = client.page(gte_ms=0, size=1, search_after=None)
            report.add("sorted query", "ok", f"sort by {config.time_field} then {config.tiebreaker_field} accepted")
            newest = client.newest()
    except ConnectorError as error:
        report.add("Indexer", "fail", error.message)
        report.verdict = {"auth_failed": "authentication failed", "tls_error": "TLS error",
                          "disconnected": "unreachable"}.get(error.kind, "configuration error")
        return report

    if not page:
        report.add("telemetry", "warn", "connected and authorized, but no alert documents exist yet")
        report.verdict = "connected; telemetry not yet verified (no alerts)"
    else:
        record = hit_to_record(page[0])
        if hasattr(record, "alert"):
            alert = record.alert
            nulls = [f for f in ("event_timestamp", "rule_id", "rule_level", "rule_description", "rule_groups_json",
                                 "decoder", "agent_id") if getattr(alert, f) is None]
            report.add("normalization", "ok" if not alert.issues else "warn",
                       f"oldest alert {page[0].index}/{page[0].doc_id} normalized; null fields {nulls}; "
                       f"issues {[i.code for i in alert.issues]}")
        if newest is not None and newest.sort:
            status, detail = freshness(int(newest.sort[0]), clock(), config.freshness_seconds)
            when = datetime.fromtimestamp(int(newest.sort[0]) / 1000, tz=timezone.utc)
            report.add("freshness", "ok" if status == "current" else "warn",
                       f"newest alert {when.isoformat()} ({human_age(clock().timestamp() - when.timestamp())} old): {status}")
        report.verdict = "telemetry verified"

    api = profile.manager_api
    if api is not None and api.enabled:
        try:
            api_password = resolve_password(api, secrets)
            if probe_network and not _network_steps(report, "Server API", api):
                raise ConnectorError("disconnected", "Server API not reachable")
            with ManagerApiClient(api, api_password, registry=registry, transport=transport) as manager:
                agents = manager.agents()
            enrolled = [a for a in agents if a.get("id") != "000"]
            report.add("Server API", "ok", f"{len(agents)} agents listed, {len(enrolled)} enrolled besides the manager"
                       + ("; no agents enrolled yet" if not enrolled else ""))
        except ConnectorError as error:
            report.add("Server API", "warn", f"{error.message} (optional; alert ingestion does not depend on it)")
    return report
