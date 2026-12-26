"""Property 6: Vocabulary coverage correctness (real primary pipeline).

For any alert, the computed Vocabulary Coverage equals the number of the five
categorical features whose value - after the pipeline's own fitted imputation -
is a category of the primary model's fitted encoder (own column or infrequent
group), is an integer in [0, 5], treats a missing rule_id as out-of-vocabulary,
and marks the alert in-distribution exactly when coverage is 5.

Validates: Requirements 3.1
"""

from __future__ import annotations

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st

from socmation.ml.coverage import INFREQUENT, KNOWN, UNSEEN, CoverageAnalyzer
from socmation.ml.features import adapt_record, to_frame
from tests.properties.m2_strategies import alert_features

pytestmark = pytest.mark.real_models

CATEGORICAL = ("rule_id", "rule_groups", "decoder", "event_name", "protocol")


@pytest.fixture(scope="module")
def fitted(real_registry):
    pipeline = real_registry.primary.pipeline
    branch = dict((n, t) for n, t, _ in pipeline.named_steps["preprocessor"].transformers_)["categorical"]
    imputer, encoder = branch.named_steps["imputer"], branch.named_steps["encoder"]
    return CoverageAnalyzer(pipeline), imputer, encoder


def _missing(value) -> bool:
    return isinstance(value, float) and math.isnan(value)


@given(records=st.lists(alert_features, min_size=1, max_size=6))
def test_p06_coverage_matches_fitted_imputer_and_encoder(fitted, records):
    analyzer, imputer, encoder = fitted
    adapted = [adapt_record(r) for r in records]
    results = analyzer.analyze(to_frame(adapted))
    assert len(results) == len(adapted)
    for record, result in zip(adapted, results):
        expected_statuses = {}
        for i, feature in enumerate(CATEGORICAL):
            value = record[feature]
            if _missing(value):
                if feature == "rule_id":
                    expected_statuses[feature] = UNSEEN
                    continue
                value = imputer.statistics_[i]  # the fitted fill value, read from the pipeline
            categories = set(encoder.categories_[i].tolist())
            rare = set(encoder.infrequent_categories_[i].tolist()) if encoder.infrequent_categories_[i] is not None else set()
            expected_statuses[feature] = INFREQUENT if value in rare else KNOWN if value in categories else UNSEEN
        assert {f.feature: f.status for f in result.features} == expected_statuses
        assert result.coverage == sum(s != UNSEEN for s in expected_statuses.values())
        assert 0 <= result.coverage <= 5 and isinstance(result.coverage, int)
        assert result.in_distribution == (result.coverage == 5)
        assert set(result.numeric_imputed) == ({"rule_level"} if _missing(record["rule_level"]) else set())
