"""Source and normalized alert records (canonical internal representation)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

RAW_FORMAT_CSV = "csv_row"
RAW_FORMAT_JSON = "json"

# Internal alert fields that feed the six model features (M2 scoring).
# internal field -> model feature name
MODEL_FEATURE_FIELDS: dict[str, str] = {
    "rule_level": "rule_level",
    "rule_id": "rule_id",
    "rule_groups_json": "rule_groups",
    "decoder": "decoder",
    "rule_description": "event_name",
    "protocol": "protocol",
}


@dataclass(frozen=True)
class RawRecord:
    """One source record exactly as received.

    ``raw_record`` is the unchanged source text: a CSV row (without its final
    line terminator) or a JSON document.
    """

    source_system: str
    source_index: str
    source_doc_id: str
    raw_record: str
    raw_format: str


@dataclass(frozen=True)
class NormalizationIssue:
    """A source value that could not be converted to the internal schema.

    The internal field is left null and this issue is stored with the alert.
    ``affects_scoring`` marks model-feature fields: an alert with such an issue
    is not scoreable and must not reach the models as a "missing" value.
    """

    field: str
    source_field: str
    code: str
    message: str
    source_value: str | None
    affects_scoring: bool


@dataclass(frozen=True)
class NormalizedAlert:
    """Operational alert fields plus provenance. Contains no dataset labels."""

    source_system: str
    source_index: str
    source_doc_id: str
    raw_record: str
    raw_format: str
    mapping_version: str
    wazuh_alert_id: str | None = None
    event_timestamp: datetime | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    agent_ip: str | None = None
    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str | None = None
    rule_groups_json: str | None = None
    mitre_ids_json: str | None = None
    decoder: str | None = None
    location: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_user: str | None = None
    dst_user: str | None = None
    protocol: str | None = None
    full_log: str | None = None
    issues: tuple[NormalizationIssue, ...] = field(default_factory=tuple)

    @property
    def has_scoring_issues(self) -> bool:
        return any(issue.affects_scoring for issue in self.issues)


@dataclass(frozen=True)
class DatasetLabels:
    """Dataset label values copied verbatim from the source. Evaluation only.

    These are the dataset's own labels, not verified maliciousness, and must
    never influence operational prioritization or case decisions.
    """

    scenario: str | None = None
    duplicate_group_id: str | None = None
    original_label: str | None = None
    target: str | None = None


@dataclass(frozen=True)
class NormalizedRecord:
    """Result of normalizing one source record: the operational alert and, separately, labels."""

    alert: NormalizedAlert
    dataset_labels: DatasetLabels | None = None
