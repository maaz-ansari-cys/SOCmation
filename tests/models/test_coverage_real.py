"""Coverage against the real primary pipeline (Requirement 3.1, task 10.1). Uses the three actual artifacts."""

from __future__ import annotations

import numpy as np
import pytest

from socmation.ml.coverage import INFREQUENT, KNOWN, UNSEEN, CoverageAnalyzer
from socmation.ml.features import adapt_to_frame, to_frame, adapt_record
from tests.probes import PROBES, probe

pytestmark = pytest.mark.real_models

CATEGORICAL = ("rule_id", "rule_groups", "decoder", "event_name", "protocol")


@pytest.fixture(scope="module")
def analyzer(real_registry):
    return CoverageAnalyzer(real_registry.primary.pipeline)


def encoder_statuses(pipeline, frame):
    """Independent oracle: classify each feature from the fitted encoder's actual output block."""
    preprocessor = pipeline.named_steps["preprocessor"]
    branch = dict((name, transformer) for name, transformer, _ in preprocessor.transformers_)["categorical"]
    encoder = branch.steps[-1][1]
    encoded = encoder.transform(branch[:-1].transform(frame[list(CATEGORICAL)]))
    encoded = encoded.toarray() if hasattr(encoded, "toarray") else np.asarray(encoded)
    names = list(encoder.get_feature_names_out(list(CATEGORICAL)))
    statuses = []
    for row in encoded:
        offset, row_status = 0, {}
        for i, feature in enumerate(CATEGORICAL):
            infrequent = encoder.infrequent_categories_[i]
            width = len(encoder.categories_[i]) - (len(infrequent) if infrequent is not None else 0) + (1 if infrequent is not None else 0)
            block, block_names = row[offset : offset + width], names[offset : offset + width]
            hot = [n for n, v in zip(block_names, block) if v]
            row_status[feature] = UNSEEN if not hot else INFREQUENT if hot[0].endswith("infrequent_sklearn") else KNOWN
            offset += width
        assert offset == len(names)
        statuses.append(row_status)
    return statuses


def test_all_three_models_share_one_vocabulary(real_registry):
    analyzers = [CoverageAnalyzer(m.pipeline) for m in real_registry.models()]
    for feature in CATEGORICAL:
        assert len({a.vocabulary(feature) for a in analyzers}) == 1


@pytest.mark.parametrize(
    "name, coverage, unseen",
    [
        ("A", 5, []),
        ("B", 5, []),
        ("C", 1, ["rule_id", "rule_groups", "decoder", "event_name"]),
        ("D", 2, ["rule_id", "rule_groups", "event_name"]),
        ("E", 2, ["rule_id", "rule_groups", "event_name"]),
    ],
)
def test_probe_coverage(analyzer, name, coverage, unseen):
    (result,) = analyzer.analyze(adapt_to_frame(PROBES[name]))
    assert result.coverage == coverage and result.names(UNSEEN) == unseen
    assert result.in_distribution == (coverage == 5)


def test_missing_protocol_is_imputed_to_a_training_category(analyzer):
    (result,) = analyzer.analyze(adapt_to_frame(PROBES["B"]))
    protocol = {f.feature: f for f in result.features}["protocol"]
    assert protocol.missing and protocol.status == KNOWN and protocol.value_seen == "'Unknown'"
    assert "imputer" in protocol.note


def test_missing_rule_id_is_always_out_of_vocabulary(analyzer):
    (result,) = analyzer.analyze(adapt_to_frame(probe("A", rule_id=None)))
    rule_id = {f.feature: f for f in result.features}["rule_id"]
    assert rule_id.status == UNSEEN and rule_id.missing and "always out-of-vocabulary" in rule_id.note
    assert result.coverage == 4 and not result.in_distribution


@pytest.mark.parametrize("feature", ["rule_groups", "event_name"])
def test_missing_text_features_without_unknown_category_are_unseen(analyzer, feature):
    (result,) = analyzer.analyze(adapt_to_frame(probe("A", **{feature: None})))
    assert {f.feature: f.status for f in result.features}[feature] == UNSEEN


def test_infrequent_category_is_covered_but_distinguished(analyzer):
    (result,) = analyzer.analyze(adapt_to_frame(probe("A", protocol="DELETE")))
    assert result.names(INFREQUENT) == ["protocol"] and result.coverage == 5 and result.in_distribution
    (unseen,) = analyzer.analyze(adapt_to_frame(probe("A", protocol="NEVER-SEEN")))
    assert unseen.names(UNSEEN) == ["protocol"] and not unseen.in_distribution


def test_infrequent_vocabulary_matches_the_encoder(analyzer):
    _, rare = analyzer.vocabulary("protocol")
    assert rare == {"DELETE", "PROPFIND"}
    _, rare_rules = analyzer.vocabulary("rule_id")
    assert rare_rules == {31510}


def test_missing_rule_level_is_reported_as_imputed_numeric(analyzer):
    (result,) = analyzer.analyze(adapt_to_frame(probe("A", rule_level=None)))
    assert result.numeric_imputed == ("rule_level",) and result.coverage == 5


def test_coverage_matches_encoder_output_for_varied_inputs(real_registry, analyzer):
    variants = [PROBES[n] for n in PROBES] + [
        probe("A", rule_id=None), probe("A", decoder=None), probe("A", protocol="DELETE"), probe("A", protocol="X"),
        probe("B", rule_id=31510), probe("B", event_name="CMS (WordPress or Joomla) brute force attempt."),
        {name: None for name in ("rule_level", "rule_id", "rule_groups", "decoder", "event_name", "protocol")},
    ]
    frame = to_frame([adapt_record(v) for v in variants])
    oracle = encoder_statuses(real_registry.primary.pipeline, frame)
    for result, expected in zip(analyzer.analyze(frame), oracle):
        assert {f.feature: f.status for f in result.features} == expected


def test_batch_and_single_coverage_agree(analyzer):
    records = [adapt_record(PROBES[n]) for n in sorted(PROBES)] + [adapt_record(probe("A", rule_id=None))]
    batch = analyzer.analyze(to_frame(records))
    singles = [analyzer.analyze(to_frame([r]))[0] for r in records]
    assert [b.to_dict() for b in batch] == [s.to_dict() for s in singles]


def test_frame_must_come_from_the_adapter(analyzer):
    frame = adapt_to_frame(PROBES["A"])
    with pytest.raises(ValueError):
        analyzer.analyze(frame[list(reversed(frame.columns))])
    assert analyzer.analyze(frame.iloc[0:0]) == []
