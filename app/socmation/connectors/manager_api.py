"""Optional read-only Wazuh Server (Manager) API client: agent inventory (task 28; Requirements 9.1, 9.4).

Requests are limited to ``POST /security/user/authenticate`` (obtains a
short-lived token; changes nothing) and ``GET /agents`` (paged). No enrollment,
restart, upgrade, configuration or active-response endpoint can be called.

The inventory is stored in ``wazuh_agents`` (refreshed in place; agents no
longer listed are kept with ``in_inventory = false``). An empty inventory is a
valid result. A failure only sets ``connector_state.manager_status``; it never
affects Indexer ingestion. Alert enrichment from this inventory is not wired
into the M3 enrichment step in M6 (see docs/m6-verification.md).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

import httpx
from sqlalchemy import select, update

from socmation.config.secrets import RedactionRegistry, SecretResolver
from socmation.config.settings import ManagerApiConfig, WazuhProfile
from socmation.connectors.http import (
    AUTH_FAILED,
    BAD_RESPONSE,
    Allowed,
    ConnectorError,
    GuardedClient,
    basic_auth,
    endpoint_label,
    resolve_password,
)
from socmation.connectors.state import ensure_state
from socmation.persistence.database import Database
from socmation.persistence.models import ConnectorState, WazuhAgent
from socmation.persistence.types import utc_now

logger = logging.getLogger(__name__)

AGENT_FIELDS = "id,name,ip,status,os.name,os.version,version,node_name,group,lastKeepAlive,dateAdd"


class ManagerApiClient:
    def __init__(self, config: ManagerApiConfig, password, *, registry: RedactionRegistry, transport=None) -> None:
        self.config = config
        self.registry = registry
        self._login = GuardedClient(
            config, allowed=[Allowed("POST", lambda p: p == "/security/user/authenticate")], registry=registry,
            auth=basic_auth(config, password), transport=transport,
        )
        self._api = GuardedClient(config, allowed=[Allowed("GET", lambda p: p == "/agents")], registry=registry,
                                  auth=None, transport=transport)
        self._token: str | None = None

    @property
    def label(self) -> str:
        return self._api.label

    def __enter__(self) -> "ManagerApiClient":
        return self

    def __exit__(self, *exc) -> None:
        self._login.close()
        self._api.close()

    def authenticate(self) -> None:
        _, body = self._login.request_json("POST", "/security/user/authenticate")
        token = body.get("data", {}).get("token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise ConnectorError(AUTH_FAILED, f"{self.label}: authentication returned no token")
        self.registry.register(token)
        self._token = token

    def agents(self) -> list[dict]:
        if self._token is None:
            self.authenticate()
        items: list[dict] = []
        offset = 0
        while True:
            _, body = self._api.request_json(
                "GET", "/agents", headers={"Authorization": f"Bearer {self._token}"},
                params={"limit": str(self.config.page_size), "offset": str(offset), "select": AGENT_FIELDS},
            )
            data = body.get("data") if isinstance(body, dict) else None
            page = data.get("affected_items") if isinstance(data, dict) else None
            if not isinstance(page, list):
                raise ConnectorError(BAD_RESPONSE, f"{self.label}: /agents response has no data.affected_items list")
            items.extend(a for a in page if isinstance(a, dict))
            total = data.get("total_affected_items")
            offset += len(page)
            if not page or not isinstance(total, int) or offset >= total:
                return items


def _text(value) -> str | None:
    return value if isinstance(value, str) and value != "" else None


@dataclass
class InventoryResult:
    profile_id: str
    status: str
    detail: str
    agents: int = 0


class AgentInventorySync:
    def __init__(
        self, database: Database, profile: WazuhProfile, *, secrets: SecretResolver, registry: RedactionRegistry,
        clock: Callable[[], datetime] = utc_now, transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.database = database
        self.profile = profile
        self.secrets = secrets
        self.registry = registry
        self.clock = clock
        self.transport = transport

    def is_due(self) -> bool:
        config = self.profile.manager_api
        if not self.profile.enabled or config is None or not config.enabled:
            return False
        with self.database.read() as session:
            state = session.get(ConnectorState, self.profile.id)
            checked = state.manager_checked_at if state else None
        return checked is None or (self.clock() - checked).total_seconds() >= config.refresh_interval_seconds

    def run(self) -> InventoryResult:
        config = self.profile.manager_api
        if config is None or not config.enabled:
            return InventoryResult(self.profile.id, "not_configured", "no Server API endpoint configured")
        try:
            password = resolve_password(config, self.secrets)
            with ManagerApiClient(config, password, registry=self.registry, transport=self.transport) as client:
                agents = client.agents()
        except ConnectorError as error:
            self._record(error.kind, error.message, None)
            logger.warning("Connector %s: Server API %s: %s (alert ingestion continues)", self.profile.id, error.kind,
                           error.message)
            return InventoryResult(self.profile.id, error.kind, error.message)
        now = self.clock()
        with self.database.write() as session:
            seen = set()
            for item in agents:
                agent_id = _text(item.get("id"))
                if agent_id is None:
                    continue
                seen.add(agent_id)
                os_info = item.get("os") if isinstance(item.get("os"), dict) else {}
                groups = item.get("group")
                values = dict(
                    name=_text(item.get("name")), ip=_text(item.get("ip")), status=_text(item.get("status")),
                    os_name=_text(os_info.get("name")), os_version=_text(os_info.get("version")),
                    agent_version=_text(item.get("version")), node_name=_text(item.get("node_name")),
                    groups_json=json.dumps(groups) if isinstance(groups, list) else None,
                    last_keep_alive=_text(item.get("lastKeepAlive")), registered_at=_text(item.get("dateAdd")),
                    in_inventory=True, fetched_at=now,
                )
                row = session.get(WazuhAgent, (self.profile.id, agent_id))
                if row is None:
                    session.add(WazuhAgent(profile_id=self.profile.id, agent_id=agent_id, first_seen_at=now, **values))
                else:
                    for key, value in values.items():
                        setattr(row, key, value)
            stale = select(WazuhAgent.agent_id).where(WazuhAgent.profile_id == self.profile.id,
                                                      WazuhAgent.in_inventory.is_(True))
            gone = [a for a in session.execute(stale).scalars() if a not in seen]
            if gone:
                session.execute(update(WazuhAgent).where(WazuhAgent.profile_id == self.profile.id,
                                                         WazuhAgent.agent_id.in_(gone))
                                .values(in_inventory=False, fetched_at=now))
        enrolled = len([a for a in seen if a != "000"])
        detail = f"{endpoint_label(config.url)}: {len(seen)} agents listed ({enrolled} enrolled besides the manager)"
        if enrolled == 0:
            detail += "; no agents enrolled yet"
        self._record("connected", detail, len(seen))
        return InventoryResult(self.profile.id, "connected", detail, len(seen))

    def _record(self, status: str, detail: str, agents: int | None) -> None:
        now = self.clock()
        with self.database.write() as session:
            state = ensure_state(session, self.profile.id, now=now)
            state.manager_status, state.manager_detail, state.manager_checked_at = status, detail, now
            if agents is not None:
                state.agents_known = agents
            state.updated_at = now
