"""Normalizer: field mapping, provenance, missing values and structured issues (Requirement 6)."""

from __future__ import annotations

import copy
import csv
import json
from datetime import datetime, timezone

import pytest

from socmation.ingestion.normalizer import (
    CSV_MAPPING_VERSION,
    WAZUH_MAPPING_VERSION,
    NormalizationError,
    normalize_csv_row,
    normalize_wazuh,
)
from socmation.ingestion.records import MODEL_FEATURE_FIELDS, RAW_FORMAT_CSV, RAW_FORMAT_JSON, RawRecord
from socmation.ml.features import adapt_record
from tests.dbsupport import FEATURES, LABELS, ROW_A, ROW_B, WAZUH_ALERT, row_text, wazuh_text

INDEX = "wazuh-alerts-4.x-2026.12.10"


def _wazuh(document=None, *, text=None) -> RawRecord:
    return RawRecord("wazuh", INDEX, "doc-1", text if text is not None else wazuh_text(document), RAW_FORMAT_JSON)


def _csv(row: dict, header=FEATURES):
    header = list(header)
    values = [row.get(c, "") for c in header]
    raw = RawRecord("csv", "csv:" + "b" * 64, "3", row_text(values), RAW_FORMAT_CSV)
    return normalize_csv_row(raw, header, values)


def _issue_map(alert):
    return {i.field: i for i in alert.issues}


# ----------------------------------------------------------------------------- Wazuh mapping (6.1, 6.3, 6.5)


def test_wazuh_required_fields_are_mapped():
    alert = normalize_wazuh(_wazuh())
    assert alert.rule_level == 5
    assert alert.rule_id == "31101"
    assert alert.rule_groups_json == '["web", "accesslog", "attack"]'
    assert alert.rule_description == "Web server 400 error code."
    assert alert.decoder == "web-accesslog"
    assert alert.issues == ()


def test_wazuh_context_fields_are_mapped():
    alert = normalize_wazuh(_wazuh())
    assert (alert.agent_id, alert.agent_name, alert.agent_ip) == ("001", "web-01", "10.0.0.5")
    assert alert.protocol == "GET" and alert.src_ip == "203.0.113.9"
    assert alert.location == "/var/log/nginx/access.log"
    assert alert.full_log == WAZUH_ALERT["full_log"]
    assert alert.mitre_ids_json == '["T1190"]'
    assert alert.dst_ip is None and alert.src_user is None and alert.dst_user is None


def test_wazuh_provenance_and_timestamp_are_retained():
    raw = _wazuh(text=wazuh_text(indent=4, sort_keys=True))
    alert = normalize_wazuh(raw)
    assert alert.raw_record == raw.raw_record
    assert (alert.source_system, alert.source_index, alert.source_doc_id) == ("wazuh", INDEX, "doc-1")
    assert alert.wazuh_alert_id == "1702203330.123456"
    assert alert.event_timestamp == datetime(2026, 12, 10, 10, 15, 30, 123000, tzinfo=timezone.utc)
    assert alert.mapping_version == WAZUH_MAPPING_VERSION
    assert alert.raw_format == RAW_FORMAT_JSON


def test_wazuh_absent_fields_become_null_without_issues():
    alert = normalize_wazuh(_wazuh({"id": "1"}))
    for field in MODEL_FEATURE_FIELDS:
        assert getattr(alert, field) is None
    assert alert.event_timestamp is None
    assert alert.issues == ()


def test_wazuh_json_null_values_are_missing():
    document = copy.deepcopy(WAZUH_ALERT)
    document["rule"]["level"] = None
    document["decoder"]["name"] = None
    alert = normalize_wazuh(_wazuh(document))
    assert alert.rule_level is None and alert.decoder is None and alert.issues == ()


@pytest.mark.parametrize(
    "path, value, field, code",
    [
        (("rule", "level"), "high", "rule_level", "invalid_integer"),
        (("rule", "level"), 5.5, "rule_level", "invalid_integer"),
        (("rule", "level"), True, "rule_level", "invalid_integer"),
        (("rule", "level"), -1, "rule_level", "invalid_integer"),
        (("rule", "level"), [5], "rule_level", "invalid_type"),
        (("rule", "id"), "abc", "rule_id", "invalid_rule_id"),
        (("rule", "id"), True, "rule_id", "invalid_rule_id"),
        (("rule", "id"), 31101.5, "rule_id", "invalid_rule_id"),
        (("rule", "groups"), "web", "rule_groups_json", "invalid_type"),
        (("rule", "groups"), ["web", 1], "rule_groups_json", "invalid_json_array"),
        (("rule", "description"), 7, "rule_description", "invalid_type"),
        (("decoder", "name"), {"x": 1}, "decoder", "invalid_type"),
        (("data", "protocol"), 6, "protocol", "invalid_type"),
    ],
)
def test_wazuh_malformed_model_feature_records_scoring_issue(path, value, field, code):
    document = copy.deepcopy(WAZUH_ALERT)
    document[path[0]][path[1]] = value
    raw = _wazuh(document)
    alert = normalize_wazuh(raw)
    issue = _issue_map(alert)[field]
    assert getattr(alert, field) is None
    assert issue.code == code and issue.affects_scoring
    assert issue.source_field == ".".join(path)
    assert issue.source_value == (value if isinstance(value, str) else json.dumps(value))
    assert alert.has_scoring_issues
    assert alert.raw_record == raw.raw_record
    assert json.loads(alert.raw_record)[path[0]][path[1]] == value


def test_wazuh_non_object_parent_is_an_issue_not_a_missing_value():
    document = copy.deepcopy(WAZUH_ALERT)
    document["rule"] = "not-an-object"
    alert = normalize_wazuh(_wazuh(document))
    issues = _issue_map(alert)
    for field in ("rule_level", "rule_id", "rule_groups_json", "rule_description"):
        assert issues[field].code == "invalid_type" and issues[field].affects_scoring
    assert alert.has_scoring_issues


def test_wazuh_non_feature_issue_does_not_affect_scoring():
    document = copy.deepcopy(WAZUH_ALERT)
    document["timestamp"] = "10/Dec/2026 10:15"
    document["agent"]["ip"] = 10
    alert = normalize_wazuh(_wazuh(document))
    issues = _issue_map(alert)
    assert issues["event_timestamp"].code == "invalid_timestamp" and not issues["event_timestamp"].affects_scoring
    assert issues["agent_ip"].code == "invalid_type" and not issues["agent_ip"].affects_scoring
    assert not alert.has_scoring_issues


def test_wazuh_naive_timestamp_is_not_assumed_utc():
    document = copy.deepcopy(WAZUH_ALERT)
    document["timestamp"] = "2026-12-10T10:15:30"
    alert = normalize_wazuh(_wazuh(document))
    assert alert.event_timestamp is None
    assert _issue_map(alert)["event_timestamp"].code == "invalid_timestamp"


def test_wazuh_numeric_rule_id_becomes_text():
    document = copy.deepcopy(WAZUH_ALERT)
    document["rule"]["id"] = 31101
    assert normalize_wazuh(_wazuh(document)).rule_id == "31101"


@pytest.mark.parametrize("text", ["not json", "[1, 2]", '"string"', "{bad"])
def test_wazuh_unparseable_documents_raise(text):
    with pytest.raises(NormalizationError):
        normalize_wazuh(_wazuh(text=text))


def test_wazuh_wrong_raw_format_raises():
    with pytest.raises(NormalizationError):
        normalize_wazuh(RawRecord("wazuh", INDEX, "1", wazuh_text(), RAW_FORMAT_CSV))


# ----------------------------------------------------------------------------- CSV mapping


def test_csv_row_maps_all_features():
    result = _csv(ROW_A)
    alert = result.alert
    assert (alert.rule_level, alert.rule_id, alert.decoder, alert.rule_description, alert.protocol) == (
        5, "31101", "web-accesslog", "Web server 400 error code.", "GET",
    )
    assert alert.rule_groups_json == '["web", "accesslog", "attack"]'
    assert alert.mapping_version == CSV_MAPPING_VERSION
    assert alert.event_timestamp is None and alert.wazuh_alert_id is None
    assert alert.issues == () and result.dataset_labels is None


def test_csv_empty_cells_are_missing_without_issues():
    result = _csv({name: "" for name in FEATURES})
    for field in MODEL_FEATURE_FIELDS:
        assert getattr(result.alert, field) is None
    assert result.alert.issues == ()


@pytest.mark.parametrize(
    "column, value, field, code",
    [
        ("rule_level", "abc", "rule_level", "invalid_integer"),
        ("rule_level", "5.0", "rule_level", "invalid_integer"),
        ("rule_level", " 5", "rule_level", "invalid_integer"),
        ("rule_level", "-3", "rule_level", "invalid_integer"),
        ("rule_id", "31101.0", "rule_id", "invalid_rule_id"),
        ("rule_id", "abc", "rule_id", "invalid_rule_id"),
        ("rule_id", "+31101", "rule_id", "invalid_rule_id"),
        ("rule_groups", "['web', 'accesslog']", "rule_groups_json", "invalid_json_array"),
        ("rule_groups", "web,accesslog", "rule_groups_json", "invalid_json_array"),
        ("rule_groups", '{"a": 1}', "rule_groups_json", "invalid_json_array"),
        ("rule_groups", "[1, 2]", "rule_groups_json", "invalid_json_array"),
    ],
)
def test_csv_malformed_feature_is_null_with_scoring_issue(column, value, field, code):
    result = _csv(dict(ROW_A, **{column: value}))
    issue = _issue_map(result.alert)[field]
    assert getattr(result.alert, field) is None
    assert (issue.code, issue.source_field, issue.source_value, issue.affects_scoring) == (code, column, value, True)
    assert result.alert.has_scoring_issues
    (parsed_raw,) = csv.reader([result.alert.raw_record])
    assert parsed_raw[list(FEATURES).index(column)] == value


def test_csv_text_values_are_not_stripped_or_changed():
    result = _csv(dict(ROW_A, decoder="  web-accesslog ", event_name="Line one\nline two"))
    assert result.alert.decoder == "  web-accesslog "
    assert result.alert.rule_description == "Line one\nline two"


def test_csv_rule_groups_compact_json_is_canonicalized():
    result = _csv(dict(ROW_A, rule_groups='["web","accesslog"]'))
    assert result.alert.rule_groups_json == '["web", "accesslog"]'


def test_csv_dataset_labels_are_separate_and_verbatim():
    header = list(FEATURES) + list(LABELS)
    labels = {"scenario": "fox", "duplicate_group_id": "8d7ebd59", "original_label": "false_positive", "target": "0"}
    result = _csv(dict(ROW_B, **labels), header=header)
    assert result.dataset_labels is not None
    assert vars(result.dataset_labels) == labels
    for name in LABELS:
        assert not hasattr(result.alert, name)


def test_csv_partial_label_columns_give_nulls_for_the_rest():
    header = list(FEATURES) + ["target"]
    result = _csv(dict(ROW_A, target="1"), header=header)
    assert vars(result.dataset_labels) == {"scenario": None, "duplicate_group_id": None, "original_label": None, "target": "1"}


def test_csv_labels_do_not_change_operational_fields():
    header = list(FEATURES) + list(LABELS)
    positive = _csv(dict(ROW_A, scenario="fox", target="1", original_label="true_positive"), header=header).alert
    negative = _csv(dict(ROW_A, scenario="wilson", target="0", original_label="false_positive"), header=header).alert
    operational = [f for f in vars(positive) if f not in ("raw_record",)]
    assert {f: getattr(positive, f) for f in operational} == {f: getattr(negative, f) for f in operational}


def test_csv_unrecognised_columns_stay_only_in_raw():
    header = list(FEATURES) + ["timestamp", "agent.id"]
    result = _csv(dict(ROW_A, timestamp="2026-12-10T10:00:00Z", **{"agent.id": "007"}), header=header)
    assert result.alert.event_timestamp is None and result.alert.agent_id is None
    assert "2026-12-10T10:00:00Z" in result.alert.raw_record and "007" in result.alert.raw_record


def test_csv_wrong_shapes_raise():
    raw = RawRecord("csv", "csv:x", "1", "a", RAW_FORMAT_CSV)
    with pytest.raises(NormalizationError):
        normalize_csv_row(raw, list(FEATURES), ["only-one"])
    with pytest.raises(NormalizationError):
        normalize_csv_row(raw, ["a"], ["1"])
    with pytest.raises(NormalizationError):
        normalize_csv_row(RawRecord("csv", "csv:x", "1", "a", RAW_FORMAT_JSON), list(FEATURES), [""] * 6)


# ----------------------------------------------------------------------------- consistency with the M0 adapter


def _adapter_input(alert):
    return {
        "rule_level": alert.rule_level,
        "rule_id": alert.rule_id,
        "rule_groups": alert.rule_groups_json,
        "decoder": alert.decoder,
        "event_name": alert.rule_description,
        "protocol": alert.protocol,
    }


@pytest.mark.parametrize("row", [ROW_A, ROW_B, {name: "" for name in FEATURES}])
def test_clean_normalized_csv_alerts_pass_the_feature_adapter(row):
    alert = _csv(row).alert
    assert not alert.has_scoring_issues
    adapt_record(_adapter_input(alert))


def test_clean_normalized_wazuh_alert_passes_the_feature_adapter():
    adapted = adapt_record(_adapter_input(normalize_wazuh(_wazuh())))
    assert adapted["rule_id"] == 31101 and adapted["rule_level"] == 5.0
