"""Adapter and real-model compatibility (Requirements 2.1, 2.2, 2.3, 2.6; M0 checkpoint).

Every test here uses the three ACTUAL model artifacts. No synthetic pipelines.
Values that must not be assumed equivalent are recorded, not asserted, and are
written to build/test-observations/m0_observations.json.
"""

from __future__ import annotations

import math

import numpy as np
import pandas as pd
import pytest

from socmation.ml.features import FEATURE_ORDER, FeatureValidationError, adapt_batch, adapt_record, adapt_to_frame
from tests.probes import EXPECTED_SCORES, MODEL_NAMES, PROBES, TOLERANCES, probe
from tests.unit.test_features import MALFORMED_RULE_IDS

pytestmark = pytest.mark.real_models

NULL_VALUES = {"None": None, "float_nan": float("nan"), "pd_NA": pd.NA, "pd_NaT": pd.NaT}
IDENTICAL = 1e-12  # for comparisons between frames that must encode identically


def _scores(registry, frame: pd.DataFrame) -> dict[str, np.ndarray]:
    return {m.name: m.pipeline.predict_proba(frame)[:, 1] for m in registry.models()}


def _single(registry, frame: pd.DataFrame) -> dict[str, float]:
    return {name: float(values[0]) for name, values in _scores(registry, frame).items()}


def _assert_valid(scores: dict[str, float]) -> None:
    assert set(scores) == set(MODEL_NAMES)
    for name, value in scores.items():
        assert math.isfinite(value), name
        assert 0.0 <= value <= 1.0, name


def _assert_close(actual: dict[str, float], expected: dict[str, float], tol: float, label: str) -> None:
    for name in MODEL_NAMES:
        diff = abs(actual[name] - expected[name])
        assert diff <= tol, f"{label} {name}: actual {actual[name]!r} expected {expected[name]!r} diff {diff:.3e} tol {tol}"


# ----------------------------------------------------------------------------- 1. probe reproduction


@pytest.mark.parametrize("probe_name", sorted(PROBES))
def test_probe_scores_reproduce_inspection(real_registry, record_observation, probe_name):
    scores = _single(real_registry, adapt_to_frame(PROBES[probe_name]))
    record_observation(f"probe_scores.{probe_name}", scores)
    _assert_close(scores, EXPECTED_SCORES[probe_name], TOLERANCES[probe_name], f"probe {probe_name}")


# ----------------------------------------------------------------------------- 2. rule_id representations


@pytest.mark.parametrize("representation", ["31101", 31101.0, np.int64(31101), np.float64(31101.0)], ids=repr)
def test_rule_id_representations_score_like_int(real_registry, representation):
    as_int = adapt_to_frame(probe("A"))
    converted = adapt_to_frame(probe("A", rule_id=representation))
    pd.testing.assert_frame_equal(as_int, converted)
    _assert_close(_single(real_registry, converted), _single(real_registry, as_int), 1e-6, "rule_id representation")
    _assert_close(_single(real_registry, converted), EXPECTED_SCORES["A"], TOLERANCES["A"], "probe A")


# ----------------------------------------------------------------------------- 3. null matrix through the models


def _hand_built_fill(base: str, feature: str) -> pd.DataFrame:
    frame = adapt_to_frame(probe(base))
    if feature == "rule_level":
        frame["rule_level"] = np.array([5.0], dtype=np.float64)
    else:
        column = np.empty(1, dtype=object)
        column[0] = "Unknown"
        frame[feature] = column
    return frame


@pytest.mark.parametrize("base", ["A", "B"])
@pytest.mark.parametrize("feature", FEATURE_ORDER)
def test_null_types_through_real_models(real_registry, record_observation, base, feature):
    per_null = {}
    for null_name, null_value in NULL_VALUES.items():
        frame = adapt_to_frame(probe(base, **{feature: null_value}))
        cell = frame[feature].iloc[0]
        assert isinstance(cell, float) and math.isnan(cell), f"{null_name} was not converted to np.nan"
        scores = _single(real_registry, frame)
        _assert_valid(scores)
        per_null[null_name] = scores

    reference = per_null["None"]
    for null_name, scores in per_null.items():
        _assert_close(scores, reference, IDENTICAL, f"{base}/{feature}/{null_name} vs None")

    observation = {"adapted_null_scores": reference}
    if feature != "rule_id":
        fill_name = "median 5.0" if feature == "rule_level" else "'Unknown'"
        fill_scores = _single(real_registry, _hand_built_fill(base, feature))
        observation[f"hand_built_{'median' if feature == 'rule_level' else 'unknown'}_scores"] = fill_scores
        record_observation(f"null_matrix.{base}.{feature}", observation)
        _assert_close(reference, fill_scores, IDENTICAL, f"{base}/{feature} NaN vs hand-built {fill_name}")
    else:
        record_observation(f"null_matrix.{base}.{feature}", observation)


# ----------------------------------------------------------------------------- 4. missing rule_id, three ways


@pytest.mark.parametrize("base", ["A", "B"])
def test_missing_rule_id_three_way_comparison(real_registry, record_observation, base):
    adapted_none = adapt_to_frame(probe(base, rule_id=None))
    assert adapted_none["rule_id"].dtype == object
    assert adapted_none["rule_id"].iloc[0] is np.nan

    unknown = adapt_to_frame(probe(base))
    unknown_column = np.empty(1, dtype=object)
    unknown_column[0] = "Unknown"
    unknown["rule_id"] = unknown_column

    unseen = adapt_to_frame(probe(base, rule_id=999999))
    assert unseen["rule_id"].dtype == np.int64

    results = {
        "i_rule_id_None_adapted_to_nan": _single(real_registry, adapted_none),
        "ii_hand_built_Unknown": _single(real_registry, unknown),
        "iii_hand_built_unseen_int_999999": _single(real_registry, unseen),
    }
    for scores in results.values():
        _assert_valid(scores)

    equal = {
        name: {
            "i_equals_ii": results["i_rule_id_None_adapted_to_nan"][name] == results["ii_hand_built_Unknown"][name],
            "i_equals_iii": results["i_rule_id_None_adapted_to_nan"][name]
            == results["iii_hand_built_unseen_int_999999"][name],
            "ii_equals_iii": results["ii_hand_built_Unknown"][name] == results["iii_hand_built_unseen_int_999999"][name],
        }
        for name in MODEL_NAMES
    }
    record_observation(f"missing_rule_id.{base}", {"scores": results, "exactly_equal": equal})


# ----------------------------------------------------------------------------- 5. mixed batch


def test_mixed_batch_scores_match_individual_scores(real_registry, record_observation):
    records = [probe("A"), probe("A", rule_id=None), probe("B")]
    result = adapt_batch(records)
    assert result.rejections == []
    assert result.frame["rule_id"].dtype == object
    batch = _scores(real_registry, result.frame)
    observed = {}
    for position, record in enumerate(records):
        alone = _single(real_registry, adapt_to_frame(record))
        in_batch = {name: float(batch[name][position]) for name in MODEL_NAMES}
        observed[str(position)] = {"alone": alone, "in_batch": in_batch}
        _assert_close(in_batch, alone, IDENTICAL, f"batch row {position}")
    _assert_close(observed["0"]["in_batch"], EXPECTED_SCORES["A"], TOLERANCES["A"], "batch probe A")
    _assert_close(observed["2"]["in_batch"], EXPECTED_SCORES["B"], TOLERANCES["B"], "batch probe B")
    record_observation("mixed_batch", observed)


# ----------------------------------------------------------------------------- 6. all-null record


def test_all_null_record_scores(real_registry, record_observation):
    frame = adapt_to_frame({name: None for name in FEATURE_ORDER})
    scores = _single(real_registry, frame)
    _assert_valid(scores)
    record_observation("all_null_record", scores)


# ----------------------------------------------------------------------------- 7. malformed rule_id


@pytest.mark.parametrize("value", MALFORMED_RULE_IDS, ids=repr)
def test_malformed_rule_id_is_rejected(value):
    with pytest.raises(FeatureValidationError) as info:
        adapt_record(probe("A", rule_id=value))
    assert info.value.field == "rule_id"


def test_malformed_rule_ids_rejected_in_batch_and_valid_rows_scored(real_registry):
    records = [probe("A")] + [probe("A", rule_id=v) for v in MALFORMED_RULE_IDS] + [probe("B")]
    result = adapt_batch(records)
    last = len(records) - 1
    assert result.accepted_indices == [0, last]
    assert [r.index for r in result.rejections] == list(range(1, last))
    assert all(r.field == "rule_id" for r in result.rejections)
    batch = _scores(real_registry, result.frame)
    _assert_close({n: float(batch[n][0]) for n in MODEL_NAMES}, EXPECTED_SCORES["A"], TOLERANCES["A"], "batch A")
    _assert_close({n: float(batch[n][1]) for n in MODEL_NAMES}, EXPECTED_SCORES["B"], TOLERANCES["B"], "batch B")


# ----------------------------------------------------------------------------- 8. informational observation


def _raw_frame(record: dict, object_columns: tuple[str, ...]) -> pd.DataFrame:
    """Frame built WITHOUT the adapter, keeping Python None as-is."""
    data = {}
    for name in FEATURE_ORDER:
        if name in object_columns:
            column = np.empty(1, dtype=object)
            column[0] = record[name]
            data[name] = column
        else:
            data[name] = [record[name]]
    return pd.DataFrame(data)[list(FEATURE_ORDER)]


@pytest.mark.parametrize("feature", ["protocol", "rule_id", "decoder"])
def test_observe_raw_none_without_adapter(real_registry, record_observation, feature):
    """Informational only: what happens if a raw Python None bypasses the adapter.

    Not part of the contract. The outcome is recorded either way.
    """
    record = adapt_record(probe("A"))
    record[feature] = None
    frame = _raw_frame(record, ("rule_id", "rule_groups", "decoder", "event_name", "protocol"))
    outcome = {}
    for model in real_registry.models():
        try:
            outcome[model.name] = {"score": float(model.pipeline.predict_proba(frame)[0, 1])}
        except Exception as exc:  # recording any failure is the purpose of this test
            outcome[model.name] = {"error": f"{type(exc).__name__}: {exc}"[:300]}
    nan_scores = _single(real_registry, adapt_to_frame(probe("A", **{feature: None})))
    for name in MODEL_NAMES:
        outcome[name]["adapter_nan_score"] = nan_scores[name]
    record_observation(f"raw_none_without_adapter.{feature}", outcome)
