"""Validated configuration schema (Requirement 22.1).

Configuration never holds secret values. Fields that need a secret hold the
secret's reference name, which is resolved at runtime by ``config.secrets``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ModelArtifactConfig(_Strict):
    name: str = Field(min_length=1)
    filename: str = Field(min_length=1)
    sha256: str

    @field_validator("sha256")
    @classmethod
    def _check_sha256(cls, value: str) -> str:
        if not _SHA256_RE.fullmatch(value):
            raise ValueError("sha256 must be exactly 64 lowercase hexadecimal characters")
        return value

    @field_validator("filename")
    @classmethod
    def _check_filename(cls, value: str) -> str:
        if Path(value).name != value:
            raise ValueError("filename must be a bare file name without directories")
        return value


class ModelsConfig(_Strict):
    directory: Path
    primary: str
    expected_sklearn_version: str = Field(min_length=1)
    expected_features: list[str] = Field(min_length=1)
    artifacts: list[ModelArtifactConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_artifacts(self) -> "ModelsConfig":
        names = [a.name for a in self.artifacts]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        if duplicates:
            raise ValueError(f"duplicate artifact names: {duplicates}")
        if self.primary not in names:
            raise ValueError(f"primary model '{self.primary}' is not one of the artifacts {names}")
        if len(set(self.expected_features)) != len(self.expected_features):
            raise ValueError("expected_features contains duplicates")
        return self

    def artifact(self, name: str) -> ModelArtifactConfig:
        for item in self.artifacts:
            if item.name == name:
                return item
        raise KeyError(name)


class LoggingConfig(_Strict):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"


class DatabaseConfig(_Strict):
    """SQLite application database (M1). A relative path is resolved against the project root."""

    path: Path = Path("data/socmation.db")
    busy_timeout_ms: int = Field(default=5000, ge=0, le=600_000)


class IngestionConfig(_Strict):
    """Ingestion settings (M1).

    ``csv_batch_size`` rows are committed per atomic transaction.
    ``stale_run_after_seconds``: a ``running`` run of the same source with no
    committed activity for this long is marked ``abandoned`` when the source is
    ingested again; more recent runs are treated as possibly still active.
    """

    csv_batch_size: int = Field(default=1000, ge=1, le=10_000)
    stale_run_after_seconds: int = Field(default=300, ge=1, le=7 * 24 * 3600)
    # M6: JSON / JSONL Wazuh alert exports.
    json_batch_size: int = Field(default=1000, ge=1, le=10_000)
    json_max_document_bytes: int = Field(default=256 * 1024 * 1024, ge=1024, le=4 * 1024**3)


class ScoringConfig(_Strict):
    """Alert assessment settings (M2). ``batch_size`` alerts are assessed per atomic transaction."""

    batch_size: int = Field(default=1000, ge=1, le=10_000)


PRIORITY_LEVELS: tuple[str, ...] = ("P1", "P2", "P3", "P4")


class SeverityBand(_Strict):
    """Points for Wazuh rule levels from ``min_level`` up to the next band."""

    min_level: int = Field(ge=0)
    points: float = Field(ge=0)


class PriorityThresholds(_Strict):
    """Minimum total points for P1, P2 and P3; anything lower is P4."""

    P1: float = Field(gt=0)
    P2: float = Field(gt=0)
    P3: float = Field(ge=0)

    @model_validator(mode="after")
    def _ordered(self) -> "PriorityThresholds":
        if not self.P1 > self.P2 > self.P3:
            raise ValueError("thresholds must satisfy P1 > P2 > P3")
        return self


class PriorityQueues(_Strict):
    P1: str = Field(default="case_candidate", min_length=1)
    P2: str = Field(default="case_candidate", min_length=1)
    P3: str = Field(default="triage_review", min_length=1)
    P4: str = Field(default="low_priority_review", min_length=1)

    def for_priority(self, priority: str) -> str:
        return getattr(self, priority)


class PriorityConfig(_Strict):
    """Explainable additive prioritization (M2 decision D3).

    Points only add, so no factor can lower a priority. The model factor counts
    only for scoreable, in-distribution alerts. Not-scoreable alerts that would
    land in P4 are routed to ``not_scoreable_floor_queue`` instead (decision D5).
    """

    severity_bands: list[SeverityBand] = Field(
        default_factory=lambda: [
            SeverityBand(min_level=0, points=0),
            SeverityBand(min_level=4, points=15),
            SeverityBand(min_level=7, points=30),
            SeverityBand(min_level=10, points=50),
            SeverityBand(min_level=12, points=70),
        ],
        min_length=1,
    )
    model_score_weight: float = Field(default=25, ge=0)
    mitre_technique_points: float = Field(default=5, ge=0)
    thresholds: PriorityThresholds = PriorityThresholds(P1=70, P2=50, P3=25)
    queues: PriorityQueues = PriorityQueues()
    not_scoreable_floor_queue: str = Field(default="triage_review", min_length=1)

    @model_validator(mode="after")
    def _check_bands(self) -> "PriorityConfig":
        levels = [band.min_level for band in self.severity_bands]
        if levels[0] != 0:
            raise ValueError("the first severity band must start at min_level 0")
        if any(b <= a for a, b in zip(levels, levels[1:])):
            raise ValueError("severity band min_level values must be strictly increasing")
        points = [band.points for band in self.severity_bands]
        if any(b < a for a, b in zip(points, points[1:])):
            raise ValueError("severity band points must not decrease as the level rises")
        return self


CORRELATION_KEY_FIELDS: tuple[str, ...] = (
    "agent_id", "agent_name", "agent_ip", "src_ip", "dst_ip", "src_user", "dst_user",
    "rule_id", "rule_groups_json", "decoder", "location",
)


class CorrelationConfig(_Strict):
    """Duplicate suppression and correlation (M3).

    Windows are fixed buckets aligned to the Unix epoch. ``key_strategies`` are
    tried in order; the first whose fields are all present on the alert forms
    its correlation key. Only operational alert fields may be used.
    """

    batch_size: int = Field(default=1000, ge=1, le=10_000)
    duplicate_window_seconds: int = Field(default=300, ge=1, le=86_400)
    correlation_window_seconds: int = Field(default=3600, ge=1, le=7 * 86_400)
    key_strategies: list[list[str]] = Field(
        default_factory=lambda: [["agent_id", "src_ip"], ["agent_id", "rule_groups_json"]], min_length=1
    )

    @field_validator("key_strategies")
    @classmethod
    def _check_strategies(cls, strategies: list[list[str]]) -> list[list[str]]:
        for strategy in strategies:
            if not strategy:
                raise ValueError("a key strategy needs at least one field")
            unknown = [f for f in strategy if f not in CORRELATION_KEY_FIELDS]
            if unknown:
                raise ValueError(f"fields {unknown} are not allowed in correlation keys; allowed: {list(CORRELATION_KEY_FIELDS)}")
            if len(set(strategy)) != len(strategy):
                raise ValueError("a key strategy lists a field twice")
        return strategies


class EnrichmentConfig(_Strict):
    """Authorized local enrichment sources (M3). No external services are contacted."""

    asset_inventory_path: Path | None = None


class CasesConfig(_Strict):
    """Automatic case creation (M4).

    A correlation group alone never creates a case. A case is created when a
    member alert's latest assessment priority is ``create_min_priority`` or
    higher (default P2, matching the approved ``case_candidate`` routing).
    """

    batch_size: int = Field(default=200, ge=1, le=10_000)
    create_min_priority: Literal["P1", "P2", "P3", "P4"] = "P2"


class AuthConfig(_Strict):
    min_password_length: int = Field(default=12, ge=8, le=256)


_LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


class UiConfig(_Strict):
    """Analyst UI binding (used in M7). Loopback only unless remote access is explicitly allowed."""

    host: str = "127.0.0.1"
    port: int = Field(default=8501, ge=1, le=65_535)
    allow_remote_access: bool = False

    @model_validator(mode="after")
    def _loopback_unless_allowed(self) -> "UiConfig":
        if self.host not in _LOOPBACK_HOSTS and not self.allow_remote_access:
            raise ValueError("ui.host must be a loopback address unless ui.allow_remote_access is true")
        return self


class ChecklistTask(_Strict):
    title: str = Field(min_length=1)
    required: bool = True
    description: str | None = None


class ChecklistTemplate(_Strict):
    """Investigation checklist (M5). Applies when all given match conditions hold (none = every case)."""

    id: str = Field(pattern=r"^[a-z0-9_]{1,64}$")
    rule_groups_any: list[str] = Field(default_factory=list)
    min_priority: Literal["P1", "P2", "P3", "P4"] | None = None
    tasks: list[ChecklistTask] = Field(min_length=1)


class PlaybookAction(_Strict):
    action: str = Field(min_length=1)
    params: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _known_action(self) -> "PlaybookAction":
        from socmation.workflow.catalog import ACTION_RISK_CLASSES

        if self.action not in ACTION_RISK_CLASSES:
            raise ValueError(f"unknown action {self.action!r}; known actions: {sorted(ACTION_RISK_CLASSES)}")
        return self


class Playbook(_Strict):
    id: str = Field(pattern=r"^[a-z0-9_]{1,64}$")
    enabled: bool = True
    trigger: Literal["case.created", "case.escalated", "case.alert_attached"]
    min_priority: Literal["P1", "P2", "P3", "P4"] | None = None
    rule_groups_any: list[str] = Field(default_factory=list)
    actions: list[PlaybookAction] = Field(min_length=1)


class WorkflowConfig(_Strict):
    """SOAR-inspired automation (M5). ``kill_switch: true`` stops every automated action."""

    kill_switch: bool = False
    batch_size: int = Field(default=100, ge=1, le=10_000)
    approval_expiry_hours: int = Field(default=24, ge=1, le=24 * 30)
    playbooks: list[Playbook] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_ids(self) -> "WorkflowConfig":
        ids = [p.id for p in self.playbooks]
        if len(set(ids)) != len(ids):
            raise ValueError("playbook ids must be unique")
        return self


class NotificationsConfig(_Strict):
    """In-app notifications (M5): at most ``rate_limit_count`` of one type per case and recipient per window."""

    rate_limit_count: int = Field(default=3, ge=1, le=1000)
    rate_limit_window_seconds: int = Field(default=3600, ge=1, le=7 * 86_400)
    max_delivery_attempts: int = Field(default=3, ge=1, le=20)


_SECRET_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_INDEX_PATTERN_RE = re.compile(r"^wazuh-alerts[a-z0-9._*-]*$")


class TlsConfig(_Strict):
    """TLS trust for one endpoint (M6). Verification is on by default.

    ``ca_file``: PEM bundle to trust (for Wazuh, the deployment's root CA); None
    uses the bundled public CA store. ``server_name``: the name the certificate
    must match when it differs from the URL host, for example ``127.0.0.1`` when
    the Indexer is reached through an SSH tunnel or port forward. ``verify:
    false`` disables verification; it must be written explicitly, is logged as a
    warning on every cycle and is shown in the connector status.
    """

    verify: bool = True
    ca_file: Path | None = None
    server_name: str | None = Field(default=None, min_length=1, max_length=253)

    @model_validator(mode="after")
    def _consistent(self) -> "TlsConfig":
        if not self.verify and (self.ca_file is not None or self.server_name is not None):
            raise ValueError("ca_file and server_name apply only when verify is true")
        return self


class HttpEndpointConfig(_Strict):
    """An HTTPS endpoint. The password is a secret reference name, never a value."""

    url: str
    username: str | None = Field(default=None, min_length=1, max_length=128)
    password_secret: str | None = None
    tls: TlsConfig = TlsConfig()
    connect_timeout_seconds: float = Field(default=5, gt=0, le=120)
    read_timeout_seconds: float = Field(default=30, gt=0, le=600)

    @field_validator("url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        from urllib.parse import urlsplit

        parts = urlsplit(value)
        if parts.scheme != "https":
            raise ValueError("url must use https")
        if not parts.hostname:
            raise ValueError("url must include a host")
        if parts.username is not None or parts.password is not None:
            raise ValueError("url must not contain credentials; use username and password_secret")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("url must be scheme://host[:port] without a path, query or fragment")
        try:
            parts.port
        except ValueError as exc:
            raise ValueError(f"invalid port: {exc}") from None
        return value.rstrip("/")

    @field_validator("password_secret")
    @classmethod
    def _check_secret_name(cls, value: str | None) -> str | None:
        if value is not None and not _SECRET_NAME_RE.fullmatch(value):
            raise ValueError("password_secret must be a secret reference name (letters, digits, _), not a password")
        return value

    @model_validator(mode="after")
    def _credentials_pair(self) -> "HttpEndpointConfig":
        if (self.username is None) != (self.password_secret is None):
            raise ValueError("username and password_secret must be given together")
        return self


class IndexerConfig(HttpEndpointConfig):
    """Wazuh Indexer (OpenSearch) source, read-only (Requirement 5).

    Incremental retrieval: ``time_field >= cursor - overlap_seconds``, sorted by
    ``time_field`` then ``tiebreaker_field`` ascending, paged with
    ``search_after``. ``initial_lookback_hours`` bounds the first retrieval.
    """

    index_pattern: str = "wazuh-alerts-*"
    time_field: str = Field(default="timestamp", pattern=r"^[A-Za-z@_][A-Za-z0-9@_.]{0,63}$")
    tiebreaker_field: str = Field(default="_id", pattern=r"^[A-Za-z_][A-Za-z0-9_.]{0,63}$")
    page_size: int = Field(default=500, ge=1, le=10_000)
    max_pages_per_cycle: int = Field(default=20, ge=1, le=10_000)
    overlap_seconds: int = Field(default=300, ge=0, le=7 * 86_400)
    initial_lookback_hours: int = Field(default=24, ge=0, le=24 * 365)
    freshness_seconds: int = Field(default=900, ge=1, le=30 * 86_400)

    @field_validator("index_pattern")
    @classmethod
    def _check_pattern(cls, value: str) -> str:
        if not _INDEX_PATTERN_RE.fullmatch(value):
            raise ValueError("index_pattern must be a Wazuh alerts pattern such as 'wazuh-alerts-*'")
        return value


class ManagerApiConfig(HttpEndpointConfig):
    """Optional Wazuh Server (Manager) API, read-only agent inventory. Failures never stop alert ingestion."""

    enabled: bool = True
    refresh_interval_seconds: int = Field(default=3600, ge=60, le=7 * 86_400)
    page_size: int = Field(default=500, ge=1, le=100_000)


class WazuhProfile(_Strict):
    """One Wazuh deployment (connection profile). Endpoints are configuration, never code."""

    id: str = Field(pattern=r"^[a-z0-9_]{1,32}$")
    name: str = Field(min_length=1, max_length=128)
    type: Literal["wazuh"] = "wazuh"
    enabled: bool = True
    poll_interval_seconds: int = Field(default=60, ge=5, le=86_400)
    backoff_initial_seconds: int = Field(default=10, ge=1, le=3600)
    backoff_max_seconds: int = Field(default=900, ge=1, le=86_400)
    indexer: IndexerConfig | None = None
    manager_api: ManagerApiConfig | None = None

    @model_validator(mode="after")
    def _backoff_bounds(self) -> "WazuhProfile":
        if self.backoff_max_seconds < self.backoff_initial_seconds:
            raise ValueError("backoff_max_seconds must be at least backoff_initial_seconds")
        return self


class WorkerConfig(_Strict):
    """Background worker (M6): connector syncs, then the existing processing steps in order."""

    tick_seconds: int = Field(default=5, ge=1, le=3600)
    lease_seconds: int = Field(default=300, ge=30, le=86_400)
    run_pipeline: bool = True


class Settings(_Strict):
    models: ModelsConfig
    connectors: list[WazuhProfile] = Field(default_factory=list)
    worker: WorkerConfig = WorkerConfig()
    checklists: list[ChecklistTemplate] = Field(default_factory=list)
    workflow: WorkflowConfig = WorkflowConfig()
    notifications: NotificationsConfig = NotificationsConfig()
    cases: "CasesConfig" = CasesConfig()
    auth: "AuthConfig" = AuthConfig()
    ui: "UiConfig" = UiConfig()
    logging: LoggingConfig = LoggingConfig()
    database: DatabaseConfig = DatabaseConfig()
    ingestion: IngestionConfig = IngestionConfig()
    scoring: ScoringConfig = ScoringConfig()
    priority: PriorityConfig = PriorityConfig()
    correlation: CorrelationConfig = CorrelationConfig()
    enrichment: EnrichmentConfig = EnrichmentConfig()

    @model_validator(mode="after")
    def _unique_connector_ids(self) -> "Settings":
        ids = [p.id for p in self.connectors]
        if len(set(ids)) != len(ids):
            raise ValueError("connector profile ids must be unique")
        return self
