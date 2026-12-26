"""Normalizer: maps source records into the internal alert schema (Requirement 6).

Rules applied to every source:

* The original record is kept unchanged in ``raw_record`` (6.2).
* Source identifiers and the event timestamp are retained (6.3).
* An absent source field becomes null, without an issue (6.4).
* A present value that cannot be converted becomes null **and** a structured
  ``NormalizationIssue`` is recorded, so it is never mistaken for a missing
  value. Issues on model-feature fields have ``affects_scoring=True``.
* The mapping version is recorded on every alert (6.5).

Conversions use the same acceptance rules as the M0 Feature Adapter, so a value
that normalizes cleanly will also pass the adapter in M2.

Two mappings exist:

* ``WAZUH_MAPPING_VERSION``: Wazuh 4.x alert JSON documents (fixtures in M1;
  the live connector is M6).
* ``CSV_MAPPING_VERSION``: CSV rows with the six model feature columns, as in
  the project's dataset splits. Empty CSV cells are missing values. Recognised
  dataset label columns are returned separately as ``DatasetLabels``. Any other
  column is kept only in the raw row.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from socmation.ingestion.records import (
    MODEL_FEATURE_FIELDS,
    RAW_FORMAT_CSV,
    RAW_FORMAT_JSON,
    DatasetLabels,
    NormalizationIssue,
    NormalizedAlert,
    NormalizedRecord,
    RawRecord,
)

WAZUH_MAPPING_VERSION = "wazuh-alert/1"
CSV_MAPPING_VERSION = "csv-features/1"

CSV_REQUIRED_COLUMNS: tuple[str, ...] = ("rule_level", "rule_id", "rule_groups", "decoder", "event_name", "protocol")
CSV_LABEL_COLUMNS: tuple[str, ...] = ("scenario", "duplicate_group_id", "original_label", "target")
# CSV column -> internal alert field
CSV_FEATURE_MAP: dict[str, str] = {
    "rule_level": "rule_level",
    "rule_id": "rule_id",
    "rule_groups": "rule_groups_json",
    "decoder": "decoder",
    "event_name": "rule_description",
    "protocol": "protocol",
}

_DIGITS = re.compile(r"[0-9]+")
_INT64_MAX = 2**63 - 1


class NormalizationError(ValueError):
    """The record cannot be normalized at all (e.g. a Wazuh document that is not a JSON object)."""


class _Invalid(Exception):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message


def _source_value_text(value: Any) -> str:
    """The offending value as text: strings verbatim, other JSON values as JSON."""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value)
    except (TypeError, ValueError):
        return repr(value)


# ----------------------------------------------------------------------------- converters


def _rule_id(value: Any) -> str:
    if isinstance(value, bool):
        raise _Invalid("invalid_rule_id", "booleans are not valid rule identifiers")
    if isinstance(value, str):
        if not _DIGITS.fullmatch(value):
            raise _Invalid("invalid_rule_id", "must contain only the decimal digits 0-9")
        if int(value) > _INT64_MAX:
            raise _Invalid("invalid_rule_id", "exceeds the int64 range")
        return value
    if isinstance(value, int):
        if not 0 <= value <= _INT64_MAX:
            raise _Invalid("invalid_rule_id", "must be a non-negative int64")
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer() or not 0 <= value <= _INT64_MAX:
            raise _Invalid("invalid_rule_id", "must be a finite, non-negative whole number")
        return str(int(value))
    raise _Invalid("invalid_type", f"unsupported type {type(value).__name__}")


def _rule_level_text(value: str) -> int:
    if not _DIGITS.fullmatch(value):
        raise _Invalid("invalid_integer", "must contain only the decimal digits 0-9")
    number = int(value)
    if number > _INT64_MAX:
        raise _Invalid("invalid_integer", "exceeds the int64 range")
    return number


def _rule_level_json(value: Any) -> int:
    if isinstance(value, bool):
        raise _Invalid("invalid_integer", "booleans are not valid rule levels")
    if isinstance(value, int):
        if not 0 <= value <= _INT64_MAX:
            raise _Invalid("invalid_integer", "must be a non-negative int64")
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer() or not 0 <= value <= _INT64_MAX:
            raise _Invalid("invalid_integer", "must be a finite, non-negative whole number")
        return int(value)
    if isinstance(value, str):
        return _rule_level_text(value)
    raise _Invalid("invalid_type", f"unsupported type {type(value).__name__}")


def _string_list_json(value: Any, *, parse_text: bool) -> str:
    if isinstance(value, (list, tuple)):
        items = list(value)
    elif isinstance(value, str) and parse_text:
        try:
            items = json.loads(value)
        except (json.JSONDecodeError, RecursionError):
            raise _Invalid("invalid_json_array", "text must be a JSON array of strings") from None
        if not isinstance(items, list):
            raise _Invalid("invalid_json_array", "text must be a JSON array of strings")
    else:
        raise _Invalid("invalid_type", f"must be a list of strings, not {type(value).__name__}")
    if not all(isinstance(item, str) for item in items):
        raise _Invalid("invalid_json_array", "every element must be a string")
    return json.dumps(items)


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise _Invalid("invalid_type", f"must be a string, not {type(value).__name__}")
    return value


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        raise _Invalid("invalid_type", f"must be an ISO 8601 string, not {type(value).__name__}")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise _Invalid("invalid_timestamp", "not a valid ISO 8601 timestamp") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise _Invalid("invalid_timestamp", "timestamp has no UTC offset; the time zone cannot be assumed")
    return parsed


class _Collector:
    """Applies converters and collects issues for one record."""

    def __init__(self) -> None:
        self.values: dict[str, Any] = {}
        self.issues: list[NormalizationIssue] = []

    def put(self, field_name: str, source_field: str, value: Any, converter) -> None:
        try:
            self.values[field_name] = converter(value)
        except _Invalid as invalid:
            self.values[field_name] = None
            self.issues.append(
                NormalizationIssue(
                    field=field_name,
                    source_field=source_field,
                    code=invalid.code,
                    message=f"{source_field}: {invalid.message}",
                    source_value=_source_value_text(value),
                    affects_scoring=field_name in MODEL_FEATURE_FIELDS,
                )
            )

    def parent_issue(self, field_name: str, source_field: str, parent: str, value: Any) -> None:
        self.values[field_name] = None
        self.issues.append(
            NormalizationIssue(
                field=field_name,
                source_field=source_field,
                code="invalid_type",
                message=f"{source_field}: parent '{parent}' is not an object",
                source_value=_source_value_text(value),
                affects_scoring=field_name in MODEL_FEATURE_FIELDS,
            )
        )


# ----------------------------------------------------------------------------- Wazuh JSON

# internal field -> (dotted Wazuh path, converter)
WAZUH_FIELD_MAP: dict[str, tuple[str, Any]] = {
    "wazuh_alert_id": ("id", _text),
    "event_timestamp": ("timestamp", _timestamp),
    "agent_id": ("agent.id", _text),
    "agent_name": ("agent.name", _text),
    "agent_ip": ("agent.ip", _text),
    "rule_id": ("rule.id", _rule_id),
    "rule_level": ("rule.level", _rule_level_json),
    "rule_description": ("rule.description", _text),
    "rule_groups_json": ("rule.groups", lambda v: _string_list_json(v, parse_text=False)),
    "mitre_ids_json": ("rule.mitre.id", lambda v: _string_list_json(v, parse_text=False)),
    "decoder": ("decoder.name", _text),
    "location": ("location", _text),
    "src_ip": ("data.srcip", _text),
    "dst_ip": ("data.dstip", _text),
    "src_user": ("data.srcuser", _text),
    "dst_user": ("data.dstuser", _text),
    "protocol": ("data.protocol", _text),
    "full_log": ("full_log", _text),
}

_ABSENT = object()


def _lookup(document: Mapping[str, Any], path: str) -> tuple[Any, str | None, Any]:
    """Return (value or _ABSENT, name of a non-object parent or None, that parent's value)."""
    current: Any = document
    walked: list[str] = []
    for part in path.split("."):
        if not isinstance(current, Mapping):
            return _ABSENT, ".".join(walked), current
        if part not in current:
            return _ABSENT, None, None
        current = current[part]
        walked.append(part)
    return current, None, None


def normalize_wazuh(raw: RawRecord) -> NormalizedAlert:
    """Normalize one Wazuh alert document. ``raw.raw_record`` must be JSON object text."""
    if raw.raw_format != RAW_FORMAT_JSON:
        raise NormalizationError(f"expected raw_format {RAW_FORMAT_JSON!r}, got {raw.raw_format!r}")
    try:
        document = json.loads(raw.raw_record)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise NormalizationError(f"raw record is not valid JSON: {exc}") from None
    if not isinstance(document, dict):
        raise NormalizationError("raw record must be a JSON object")

    collector = _Collector()
    for field_name, (path, converter) in WAZUH_FIELD_MAP.items():
        value, bad_parent, parent_value = _lookup(document, path)
        if bad_parent is not None:
            collector.parent_issue(field_name, path, bad_parent, parent_value)
        elif value is _ABSENT or value is None:
            collector.values[field_name] = None
        else:
            collector.put(field_name, path, value, converter)

    return NormalizedAlert(
        source_system=raw.source_system,
        source_index=raw.source_index,
        source_doc_id=raw.source_doc_id,
        raw_record=raw.raw_record,
        raw_format=raw.raw_format,
        mapping_version=WAZUH_MAPPING_VERSION,
        issues=tuple(collector.issues),
        **collector.values,
    )


# ----------------------------------------------------------------------------- CSV rows

_CSV_CONVERTERS = {
    "rule_level": _rule_level_text,
    "rule_id": _rule_id,
    "rule_groups_json": lambda v: _string_list_json(v, parse_text=True),
    "decoder": _text,
    "rule_description": _text,
    "protocol": _text,
}


def normalize_csv_row(raw: RawRecord, header: Sequence[str], values: Sequence[str]) -> NormalizedRecord:
    """Normalize one parsed CSV row.

    ``header`` must contain every column in ``CSV_REQUIRED_COLUMNS`` and
    ``values`` must have the same length as ``header``; the CSV reader rejects
    rows that do not, before normalization.
    """
    if raw.raw_format != RAW_FORMAT_CSV:
        raise NormalizationError(f"expected raw_format {RAW_FORMAT_CSV!r}, got {raw.raw_format!r}")
    if len(values) != len(header):
        raise NormalizationError(f"row has {len(values)} fields but the header has {len(header)}")
    missing = [c for c in CSV_REQUIRED_COLUMNS if c not in header]
    if missing:
        raise NormalizationError(f"header is missing required columns {missing}")

    row = dict(zip(header, values))
    collector = _Collector()
    for column, field_name in CSV_FEATURE_MAP.items():
        value = row[column]
        if value == "":
            collector.values[field_name] = None
        else:
            collector.put(field_name, column, value, _CSV_CONVERTERS[field_name])

    alert = NormalizedAlert(
        source_system=raw.source_system,
        source_index=raw.source_index,
        source_doc_id=raw.source_doc_id,
        raw_record=raw.raw_record,
        raw_format=raw.raw_format,
        mapping_version=CSV_MAPPING_VERSION,
        issues=tuple(collector.issues),
        **collector.values,
    )

    labels = None
    if any(column in row for column in CSV_LABEL_COLUMNS):
        labels = DatasetLabels(**{c: (row[c] if row.get(c, "") != "" else None) for c in CSV_LABEL_COLUMNS})
    return NormalizedRecord(alert=alert, dataset_labels=labels)
