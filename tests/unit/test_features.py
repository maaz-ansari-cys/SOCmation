"""Feature Adapter contract (Requirements 2.1, 2.2, 2.3, 2.6). No models are loaded here."""

from __future__ import annotations

import json
import math

import numpy as np
import pandas as pd
import pytest

from socmation.ml.features import (
    FEATURE_ORDER,
    FeatureValidationError,
    adapt_batch,
    adapt_record,
    adapt_to_frame,
    is_null,
    to_frame,
)
from tests.probes import probe

NULL_VALUES = {"None": None, "float_nan": float("nan"), "pd_NA": pd.NA, "pd_NaT": pd.NaT}

MALFORMED_RULE_IDS = [
    "abc", "31101.5", "31101.0", "", " 31101", "31101 ", "+31101", "-1", "3e4", "\uff13\uff11",
    True, False, np.bool_(True), np.bool_(False),
    31101.5, -1, -1.0, np.int64(-5), float("inf"), float("-inf"), np.float64("inf"),
    [31101], {"id": 31101}, b"31101", (31101,), 2**63,
]


def _is_float_nan(value) -> bool:
    return isinstance(value, float) and math.isnan(value)


# ----------------------------------------------------------------------------- order


def test_feature_order_constant():
    assert FEATURE_ORDER == ("rule_level", "rule_id", "rule_groups", "decoder", "event_name", "protocol")


def test_frame_columns_are_exact_and_ordered_regardless_of_input_order():
    shuffled = {k: probe("A")[k] for k in reversed(FEATURE_ORDER)}
    shuffled["extra_field"] = "ignored"
    frame = adapt_to_frame(shuffled)
    assert list(frame.columns) == list(FEATURE_ORDER)


def test_adapt_record_keys_are_exact_and_ordered():
    assert list(adapt_record(probe("A"))) == list(FEATURE_ORDER)


# ----------------------------------------------------------------------------- rule_id


@pytest.mark.parametrize(
    "value, expected",
    [
        (31101, 31101),
        (np.int64(31101), 31101),
        (np.int32(31101), 31101),
        ("31101", 31101),
        ("0", 0),
        ("0031101", 31101),
        (31101.0, 31101),
        (np.float64(31101.0), 31101),
        (np.float32(550.0), 550),
        (0, 0),
        (-0.0, 0),
        (2**63 - 1, 2**63 - 1),
    ],
)
def test_rule_id_accepted_values_become_int(value, expected):
    adapted = adapt_record(probe("A", rule_id=value))
    assert type(adapted["rule_id"]) is int
    assert adapted["rule_id"] == expected


@pytest.mark.parametrize("value", MALFORMED_RULE_IDS, ids=repr)
def test_rule_id_malformed_values_are_rejected(value):
    with pytest.raises(FeatureValidationError) as info:
        adapt_record(probe("A", rule_id=value))
    assert info.value.field == "rule_id"
    assert str(info.value).startswith("rule_id:")


def test_rule_id_is_never_coerced_to_null_when_malformed():
    result = adapt_batch([probe("A", rule_id="abc")])
    assert result.frame.empty
    assert result.accepted_indices == []
    assert [r.field for r in result.rejections] == ["rule_id"]


def test_rule_id_column_is_int64_without_missing_values():
    frame = to_frame([adapt_record(probe("A")), adapt_record(probe("B", rule_id="52507"))])
    assert frame["rule_id"].dtype == np.int64
    assert frame["rule_id"].tolist() == [31101, 52507]


def test_rule_id_column_is_object_with_ints_and_nan_when_missing():
    frame = to_frame([adapt_record(probe("A")), adapt_record(probe("A", rule_id=None))])
    assert frame["rule_id"].dtype == object
    values = frame["rule_id"].tolist()
    assert type(values[0]) is int and values[0] == 31101
    assert values[1] is np.nan


def test_rule_id_column_not_pandas_nullable():
    frame = to_frame([adapt_record(probe("A", rule_id=None))])
    assert not isinstance(frame["rule_id"].dtype, pd.Int64Dtype)


# ----------------------------------------------------------------------------- rule_level


@pytest.mark.parametrize("value", [5, 5.0, np.int64(5), np.float32(5.0), 0, 15])
def test_rule_level_accepted_values_become_float(value):
    adapted = adapt_record(probe("A", rule_level=value))
    assert isinstance(adapted["rule_level"], float)
    assert adapted["rule_level"] == float(value)


@pytest.mark.parametrize("value", ["5", True, np.bool_(False), float("inf"), [5], 10**400], ids=repr)
def test_rule_level_malformed_values_are_rejected(value):
    with pytest.raises(FeatureValidationError) as info:
        adapt_record(probe("A", rule_level=value))
    assert info.value.field == "rule_level"


def test_rule_level_column_is_float64():
    assert to_frame([adapt_record(probe("A"))])["rule_level"].dtype == np.float64


# ----------------------------------------------------------------------------- rule_groups


@pytest.mark.parametrize(
    "value",
    [
        ["web", "accesslog", "attack"],
        ("web", "accesslog", "attack"),
        '["web", "accesslog", "attack"]',
        '["web","accesslog","attack"]',
        '[ "web" ,  "accesslog", "attack" ]',
    ],
    ids=repr,
)
def test_rule_groups_serialized_as_default_json(value):
    assert adapt_record(probe("A", rule_groups=value))["rule_groups"] == '["web", "accesslog", "attack"]'


def test_rule_groups_preserve_order_and_do_not_sort():
    assert adapt_record(probe("A", rule_groups=["z", "a"]))["rule_groups"] == '["z", "a"]'


def test_rule_groups_empty_list_is_valid_json_array():
    assert adapt_record(probe("A", rule_groups=[]))["rule_groups"] == "[]"


@pytest.mark.parametrize(
    "value",
    [
        "['web', 'accesslog', 'attack']",
        "web,accesslog",
        '{"a": "b"}',
        '"web"',
        "[1, 2]",
        '["web", null]',
        ["web", 1],
        ["web", None],
        {"web"},
        42,
        b'["web"]',
    ],
    ids=repr,
)
def test_rule_groups_malformed_values_are_rejected(value):
    with pytest.raises(FeatureValidationError) as info:
        adapt_record(probe("A", rule_groups=value))
    assert info.value.field == "rule_groups"


# ----------------------------------------------------------------------------- text features


@pytest.mark.parametrize("name", ["decoder", "event_name", "protocol"])
def test_text_features_pass_through_unchanged(name):
    value = "  Spaced value. "
    assert adapt_record(probe("A", **{name: value}))[name] == value


@pytest.mark.parametrize("name", ["decoder", "event_name", "protocol"])
@pytest.mark.parametrize("value", [5, 1.5, True, ["GET"], b"GET"], ids=repr)
def test_text_features_reject_non_strings(name, value):
    with pytest.raises(FeatureValidationError) as info:
        adapt_record(probe("A", **{name: value}))
    assert info.value.field == name


# ----------------------------------------------------------------------------- nulls


@pytest.mark.parametrize("feature", FEATURE_ORDER)
@pytest.mark.parametrize("null_name", list(NULL_VALUES))
def test_every_null_type_becomes_np_nan_for_every_feature(feature, null_name):
    adapted = adapt_record(probe("A", **{feature: NULL_VALUES[null_name]}))
    assert adapted[feature] is np.nan
    frame = to_frame([adapted])
    cell = frame[feature].iloc[0]
    assert isinstance(cell, float) and math.isnan(cell)
    assert cell is not None and cell is not pd.NA and cell is not pd.NaT


@pytest.mark.parametrize("feature", FEATURE_ORDER)
def test_missing_key_becomes_np_nan(feature):
    record = probe("A")
    del record[feature]
    assert adapt_record(record)[feature] is np.nan


def test_numpy_float_nan_is_null():
    assert is_null(np.float32("nan")) and is_null(np.float64("nan"))
    assert not is_null(0.0) and not is_null("") and not is_null("nan")


def test_all_null_record_produces_all_nan_frame():
    frame = adapt_to_frame({})
    assert list(frame.columns) == list(FEATURE_ORDER)
    assert all(_is_float_nan(frame[c].iloc[0]) for c in FEATURE_ORDER)
    assert frame["rule_id"].dtype == object


def test_text_columns_are_object_dtype():
    frame = to_frame([adapt_record(probe("A")), adapt_record(probe("B"))])
    for name in ("rule_groups", "decoder", "event_name", "protocol"):
        assert frame[name].dtype == object


# ----------------------------------------------------------------------------- batch


def test_batch_keeps_valid_records_and_reports_rejections():
    records = [probe("A"), probe("A", rule_id=True), probe("B"), probe("B", rule_groups="['x']"), "not-a-mapping"]
    result = adapt_batch(records)
    assert result.accepted_indices == [0, 2]
    assert list(result.frame.index) == [0, 2]
    assert [(r.index, r.field) for r in result.rejections] == [(1, "rule_id"), (3, "rule_groups"), (4, "<record>")]
    assert result.frame["rule_id"].tolist() == [31101, 52507]


def test_empty_batch_produces_empty_frame_with_exact_columns():
    result = adapt_batch([])
    assert result.frame.empty
    assert list(result.frame.columns) == list(FEATURE_ORDER)


def test_error_message_names_field_and_value():
    with pytest.raises(FeatureValidationError) as info:
        adapt_record(probe("A", rule_id="31101.0"))
    message = str(info.value)
    assert "rule_id" in message and "'31101.0'" in message


def test_adapter_does_not_mutate_input():
    record = probe("B")
    snapshot = json.dumps({k: (None if is_null(v) else v) for k, v in record.items()})
    adapt_record(record)
    assert json.dumps({k: (None if is_null(v) else v) for k, v in record.items()}) == snapshot
