"""Read-only Wazuh Indexer (OpenSearch) client (task 27.1; Requirements 5.1, 5.2, 5.6, 5.8).

Requests are limited to:

* ``GET /`` (cluster name and version; optional, may be forbidden for a least-privilege user),
* ``GET /_plugins/_security/authinfo`` (who the account is and its roles),
* ``GET /<pattern>/_mapping/field/<fields>`` (field mappings of the alert indices),
* ``POST /<pattern>/_search`` (structured query body; never a query string).

``<pattern>`` is always the configured ``wazuh-alerts*`` pattern, so no other
index is read. Nothing is written, deleted or acknowledged.

Incremental query (Requirement 5.2): ``range`` on the time field ``>= cursor -
overlap`` (epoch milliseconds), sorted by the time field then the tiebreaker
(``_id`` by default) ascending; later pages use ``search_after`` with the
previous page's last sort values. ``ignore_unavailable`` and
``allow_no_indices`` make an empty deployment (no alert index yet) return no
hits rather than an error. Date-rotated indices are covered by the wildcard.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

from pydantic import SecretStr

from socmation.config.secrets import RedactionRegistry
from socmation.config.settings import IndexerConfig
from socmation.connectors.http import BAD_RESPONSE, Allowed, ConnectorError, GuardedClient, basic_auth

VERIFY_FIELDS = (
    "timestamp", "@timestamp", "id", "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre.id",
    "rule.mitre.technique", "rule.mitre.tactic", "decoder.name", "data.protocol", "data.srcip", "data.srcuser",
    "agent.id", "agent.name", "agent.ip", "manager.name", "location",
)
_SEARCH_PARAMS = {"ignore_unavailable": "true", "allow_no_indices": "true", "expand_wildcards": "open"}


@dataclass(frozen=True)
class Hit:
    index: object
    doc_id: object
    source: object
    sort: list | None


def build_query(config: IndexerConfig, *, gte_ms: int, size: int, search_after: list | None) -> dict:
    body = {
        "size": size,
        "track_total_hits": False,
        "query": {"bool": {"filter": [{"range": {config.time_field: {"gte": gte_ms, "format": "epoch_millis"}}}]}},
        "sort": [
            {config.time_field: {"order": "asc", "unmapped_type": "date"}},
            {config.tiebreaker_field: {"order": "asc"}},
        ],
    }
    if search_after is not None:
        body["search_after"] = list(search_after)
    return body


class IndexerClient:
    def __init__(
        self, config: IndexerConfig, password: SecretStr | None, *, registry: RedactionRegistry, transport=None,
    ) -> None:
        self.config = config
        self.pattern_path = "/" + quote(config.index_pattern, safe="*-._")
        pattern = self.pattern_path
        allowed = [
            Allowed("GET", lambda p: p == "/"),
            Allowed("GET", lambda p: p == "/_plugins/_security/authinfo"),
            Allowed("GET", lambda p: p.startswith(pattern + "/_mapping/field/")),
            Allowed("POST", lambda p: p == pattern + "/_search"),
        ]
        self.http = GuardedClient(config, allowed=allowed, registry=registry, auth=basic_auth(config, password),
                                  transport=transport)

    def __enter__(self) -> "IndexerClient":
        return self

    def __exit__(self, *exc) -> None:
        self.http.close()

    @property
    def label(self) -> str:
        return self.http.label

    def cluster_info(self) -> dict:
        _, body = self.http.request_json("GET", "/")
        return body if isinstance(body, dict) else {}

    def authinfo(self) -> dict:
        _, body = self.http.request_json("GET", "/_plugins/_security/authinfo")
        return body if isinstance(body, dict) else {}

    def field_mappings(self, fields: tuple[str, ...] = VERIFY_FIELDS) -> dict[str, dict[str, str]]:
        """Field type per index: {index: {field: type}}. Fields missing from an index are omitted."""
        path = f"{self.pattern_path}/_mapping/field/{quote(','.join(fields), safe=',@._')}"
        _, body = self.http.request_json("GET", path, params={"ignore_unavailable": "true", "allow_no_indices": "true"})
        result: dict[str, dict[str, str]] = {}
        if isinstance(body, dict):
            for index, data in body.items():
                mappings = data.get("mappings", {}) if isinstance(data, dict) else {}
                types = {}
                for field, spec in mappings.items():
                    leaf = field.split(".")[-1]
                    mapping = spec.get("mapping", {}) if isinstance(spec, dict) else {}
                    detail = mapping.get(leaf) if isinstance(mapping, dict) else None
                    if isinstance(detail, dict) and "type" in detail:
                        types[field] = str(detail["type"])
                result[index] = types
        return result

    def search(self, body: dict) -> list[Hit]:
        _, response = self.http.request_json("POST", self.pattern_path + "/_search", json=body, params=_SEARCH_PARAMS)
        if not isinstance(response, dict) or not isinstance(response.get("hits"), dict):
            raise ConnectorError(BAD_RESPONSE, f"{self.label}: search response has no 'hits' object")
        if response.get("timed_out"):
            raise ConnectorError("disconnected", f"{self.label}: the search timed out on the Indexer")
        shards = response.get("_shards")
        if isinstance(shards, dict) and shards.get("failed"):
            raise ConnectorError("disconnected", f"{self.label}: {shards.get('failed')} shard(s) failed; results would be incomplete")
        raw_hits = response["hits"].get("hits")
        if not isinstance(raw_hits, list):
            raise ConnectorError(BAD_RESPONSE, f"{self.label}: search response 'hits.hits' is not a list")
        hits = []
        for item in raw_hits:
            if not isinstance(item, dict):
                raise ConnectorError(BAD_RESPONSE, f"{self.label}: a search hit is not an object")
            sort = item.get("sort")
            hits.append(Hit(item.get("_index"), item.get("_id"), item.get("_source"), sort if isinstance(sort, list) else None))
        return hits

    def page(self, *, gte_ms: int, size: int, search_after: list | None) -> list[Hit]:
        return self.search(build_query(self.config, gte_ms=gte_ms, size=size, search_after=search_after))

    def newest(self) -> Hit | None:
        body = {
            "size": 1, "track_total_hits": False,
            "sort": [{self.config.time_field: {"order": "desc", "unmapped_type": "date"}}],
            "query": {"bool": {"filter": [{"exists": {"field": self.config.time_field}}]}},
        }
        hits = self.search(body)
        return hits[0] if hits else None

    def count(self) -> int:
        _, response = self.http.request_json("POST", self.pattern_path + "/_search", params=_SEARCH_PARAMS,
                                             json={"size": 0, "track_total_hits": True})
        total = response.get("hits", {}).get("total") if isinstance(response, dict) else None
        if isinstance(total, dict):
            return int(total.get("value", 0))
        return int(total or 0)
