"""M6 test support: realistic Wazuh 4.x alert documents and a fake read-only Indexer/Server API.

``FakeIndexer`` implements the subset of OpenSearch used by the connector over
``httpx.MockTransport``: wildcard index patterns across date-rotated indices,
``range`` on the time field in epoch milliseconds, sort by (time, ``_id``),
``search_after``, ``size``, field mappings, authinfo and Basic authentication.
It records every request so tests can assert that nothing but reads was sent.
No network is used.
"""

from __future__ import annotations

import base64
import copy
import fnmatch
import json
from datetime import datetime, timedelta, timezone

import httpx

from socmation.config.secrets import RedactionRegistry, SecretResolver
from socmation.config.settings import WazuhProfile

T0 = datetime(2026, 12, 11, 14, 0, tzinfo=timezone.utc)
PASSWORD = "S3cret-Reader-Pass!"
USER = "socmation_reader"


def wazuh_time(moment: datetime) -> str:
    """Wazuh's own timestamp format: milliseconds and a +0000 offset."""
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}+0000"


def ssh_failure(seconds: float, *, agent=("001", "web-01", "10.0.0.5"), src="203.0.113.9", alert_id=None) -> dict:
    moment = T0 + timedelta(seconds=seconds)
    agent_id, agent_name, agent_ip = agent
    return {
        "timestamp": wazuh_time(moment),
        "@timestamp": moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z",
        "rule": {
            "level": 5, "description": "sshd: authentication failed.", "id": "5760", "firedtimes": 3, "mail": False,
            "groups": ["syslog", "sshd", "authentication_failed"],
            "mitre": {"id": ["T1110.001", "T1021.004"], "tactic": ["Credential Access", "Lateral Movement"],
                      "technique": ["Password Guessing", "SSH"]},
            "pci_dss": ["10.2.4", "10.2.5"], "gdpr": ["IV_35.7.d", "IV_32.2"],
        },
        "agent": {"id": agent_id, "name": agent_name, "ip": agent_ip},
        "manager": {"name": "wazuh-server"},
        "id": alert_id or f"{int(moment.timestamp())}.{int(seconds * 1000) % 1000000}",
        "full_log": f"Dec 11 14:00:00 {agent_name} sshd[2211]: Failed password for root from {src} port 52144 ssh2",
        "predecoder": {"program_name": "sshd", "timestamp": "Dec 11 14:00:00", "hostname": agent_name},
        "decoder": {"parent": "sshd", "name": "sshd"},
        "data": {"srcip": src, "srcport": "52144", "dstuser": "root"},
        "location": "/var/log/auth.log",
    }


def manager_rootcheck(seconds: float) -> dict:
    """An alert the manager raises about itself (agent 000): present even with no agents enrolled."""
    moment = T0 + timedelta(seconds=seconds)
    return {
        "timestamp": wazuh_time(moment),
        "rule": {"level": 7, "description": "Host-based anomaly detection event (rootcheck).", "id": "510",
                 "groups": ["ossec", "rootcheck"], "firedtimes": 1, "mail": False},
        "agent": {"id": "000", "name": "wazuh-server"},
        "manager": {"name": "wazuh-server"},
        "id": f"{int(moment.timestamp())}.1",
        "full_log": "File '/var/tmp/x' is owned by root and has written permissions to anyone.",
        "decoder": {"name": "rootcheck"},
        "data": {"title": "File is owned by root and has written permissions to anyone.", "file": "/var/tmp/x"},
        "location": "rootcheck",
    }


def index_for(source: dict) -> str:
    moment = datetime.fromisoformat(source["timestamp"])
    return f"wazuh-alerts-4.x-{moment:%Y.%m.%d}"


def epoch_ms(source: dict, field: str = "timestamp") -> int | None:
    value = source.get(field)
    if not isinstance(value, str):
        return None
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)


class FakeIndexer:
    def __init__(self, *, user: str = USER, password: str = PASSWORD, roles=("socmation_read",)) -> None:
        self.docs: list[tuple[str, str, object]] = []
        self.user, self.password, self.roles = user, password, list(roles)
        self.requests: list[tuple[str, str, dict | None]] = []
        self.fail_next: list[object] = []  # exceptions or httpx.Response, consumed one per search
        self.forbid_search = False
        self.drop_sort = False
        self._n = 0

    def add(self, source, *, index: str | None = None, doc_id: str | None = None) -> tuple[str, str]:
        self._n += 1
        index = index or index_for(source)
        doc_id = doc_id or f"doc{self._n:06d}"
        self.docs.append((index, doc_id, copy.deepcopy(source)))
        return index, doc_id

    # ------------------------------------------------------------------ transport

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _authorized(self, request: httpx.Request) -> bool:
        expected = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        return request.headers.get("authorization") == expected

    def handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.requests.append((request.method, request.url.path, body))
        if not self._authorized(request):
            return httpx.Response(401, json={"error": "Unauthorized"})
        path = request.url.path
        if request.method == "GET" and path == "/":
            return httpx.Response(200, json={"cluster_name": "wazuh-cluster", "version": {"number": "2.19.2"}})
        if request.method == "GET" and path == "/_plugins/_security/authinfo":
            return httpx.Response(200, json={"user_name": self.user, "roles": self.roles, "backend_roles": []})
        pattern, _, action = path.lstrip("/").partition("/")
        if request.method == "GET" and action.startswith("_mapping/field/"):
            return httpx.Response(200, json=self._mappings(pattern))
        if request.method == "POST" and action == "_search":
            if self.fail_next:
                item = self.fail_next.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item
            if self.forbid_search:
                return httpx.Response(403, json={"error": {"root_cause": [{"reason": (
                    f"no permissions for [indices:data/read/search] and User [name={self.user}, backend_roles=[]]")}]}})
            return httpx.Response(200, json=self._search(pattern, body or {}))
        return httpx.Response(405, json={"error": f"{request.method} {path} not supported by the fake"})

    def _mappings(self, pattern: str) -> dict:
        result = {}
        for index in sorted({i for i, _, _ in self.docs if fnmatch.fnmatch(i, pattern)}):
            fields = {"timestamp": "date", "@timestamp": "date", "rule.id": "keyword", "rule.level": "long",
                      "rule.description": "keyword", "rule.groups": "keyword", "decoder.name": "keyword",
                      "agent.id": "keyword", "agent.name": "keyword", "agent.ip": "keyword", "data.protocol": "keyword"}
            result[index] = {"mappings": {f: {"full_name": f, "mapping": {f.split(".")[-1]: {"type": t}}}
                                          for f, t in fields.items()}}
        return result

    def _search(self, pattern: str, body: dict) -> dict:
        docs = [(i, d, s) for i, d, s in self.docs if fnmatch.fnmatch(i, pattern)]
        size = body.get("size", 10)
        if size == 0:
            return {"timed_out": False, "hits": {"total": {"value": len(docs)}, "hits": []}}
        sort_spec = body.get("sort", [])
        time_field = next(iter(sort_spec[0])) if sort_spec else "timestamp"
        descending = bool(sort_spec) and sort_spec[0][time_field].get("order") == "desc"
        filters = body.get("query", {}).get("bool", {}).get("filter", [])
        gte = None
        for f in filters:
            if "range" in f:
                gte = int(f["range"][time_field]["gte"])
        rows = []
        for index, doc_id, source in docs:
            ms = epoch_ms(source, time_field) if isinstance(source, dict) else None
            if ms is None or (gte is not None and ms < gte):
                continue
            rows.append(([ms, doc_id], index, doc_id, source))
        rows.sort(key=lambda r: tuple(r[0]), reverse=descending)
        after = body.get("search_after")
        if after is not None:
            rows = [r for r in rows if tuple(r[0]) > tuple(after)]
        hits = []
        for sort, index, doc_id, source in rows[:size]:
            hit = {"_index": index, "_id": doc_id, "_score": None, "sort": sort[: len(sort_spec)] or sort}
            if not isinstance(source, _NoSource):
                hit["_source"] = copy.deepcopy(source)
            if self.drop_sort:
                hit.pop("sort")
            hits.append(hit)
        return {"took": 1, "timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0},
                "hits": {"hits": hits}}


def no_source_doc(seconds: float) -> object:
    """A document whose hit has no _source (only its timestamp is indexed)."""
    return _NoSource(wazuh_time(T0 + timedelta(seconds=seconds)))


class _NoSource(dict):
    def __init__(self, timestamp: str) -> None:
        super().__init__(timestamp=timestamp)


class FakeManagerApi:
    def __init__(self, agents: list[dict] | None = None, *, user="socmation_api", password="Api-Pass-123!") -> None:
        self.agents = agents if agents is not None else [{"id": "000", "name": "wazuh-server", "ip": "127.0.0.1",
                                                          "status": "active", "os": {"name": "Ubuntu", "version": "24.04"},
                                                          "version": "Wazuh v4.14.1", "node_name": "node01"}]
        self.user, self.password = user, password
        self.requests: list[tuple[str, str]] = []
        self.token = "eyJhbGciOiJFUzUxMiJ9.fake-jwt-token-value.signature"

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path == "/security/user/authenticate":
            expected = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
            if request.headers.get("authorization") != expected:
                return httpx.Response(401, json={"title": "Unauthorized", "detail": "Invalid credentials"})
            return httpx.Response(200, json={"data": {"token": self.token}, "error": 0})
        if request.method == "GET" and request.url.path == "/agents":
            if request.headers.get("authorization") != f"Bearer {self.token}":
                return httpx.Response(401, json={"title": "Unauthorized"})
            offset, limit = int(request.url.params.get("offset", 0)), int(request.url.params.get("limit", 500))
            page = self.agents[offset: offset + limit]
            return httpx.Response(200, json={"data": {"affected_items": page, "total_affected_items": len(self.agents),
                                                      "failed_items": []}, "error": 0})
        return httpx.Response(405, json={"title": "not supported"})


def profile(**indexer_changes) -> WazuhProfile:
    data = {
        "id": indexer_changes.pop("profile_id", "lab"), "name": "Lab Wazuh",
        "poll_interval_seconds": indexer_changes.pop("poll", 60),
        "indexer": {"url": indexer_changes.pop("url", "https://192.0.2.10:9200"), "username": USER,
                    "password_secret": "WAZUH_INDEXER_PASSWORD", "initial_lookback_hours": 24 * 30,
                    "page_size": 3, **indexer_changes},
    }
    return WazuhProfile.model_validate(data)


def secrets(registry: RedactionRegistry | None = None, **extra) -> tuple[SecretResolver, RedactionRegistry]:
    registry = registry or RedactionRegistry()

    class Env:
        def __init__(self, values):
            self.values = values

        def get(self, name):
            from pydantic import SecretStr

            value = self.values.get(name)
            return SecretStr(value) if value else None

    values = {"WAZUH_INDEXER_PASSWORD": PASSWORD, "WAZUH_API_PASSWORD": "Api-Pass-123!", **extra}
    return SecretResolver([Env(values)], registry), registry
