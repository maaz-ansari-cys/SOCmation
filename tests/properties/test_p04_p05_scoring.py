"""Properties 4 and 5 with the three real models.

Property 4: For any valid alert, each of the three Model Scores lies in [0, 1],
and exactly three predictions are produced (and stored).
Validates: Requirements 2.4

Property 5: The agreement indicator is true if and only if the three models'
class decisions are identical. Also: spread = max - min of the probabilities, and
the disagreeing models are exactly those whose decision differs from the primary.
Validates: Requirements 2.5
"""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from socmation.ml.features import adapt_record, to_frame
from socmation.ml.scoring import ModelScorer
from tests.properties.m2_strategies import alert_features

pytestmark = pytest.mark.real_models


@pytest.fixture(scope="module")
def scorer(real_registry):
    return ModelScorer(real_registry)


@given(records=st.lists(alert_features, min_size=1, max_size=6))
def test_p04_three_probabilities_in_range_per_alert(scorer, real_registry, records):
    frame = to_frame([adapt_record(r) for r in records])
    results = scorer.score(frame)
    assert len(results) == len(records)
    for result in results:
        assert [p.model_name for p in result.predictions] == ["logistic_regression", "decision_tree", "random_forest"]
        assert sum(p.is_primary for p in result.predictions) == 1
        for prediction in result.predictions:
            assert 0.0 <= prediction.probability <= 1.0
            assert prediction.decision in (0, 1)
    for model in real_registry.models():
        decisions = model.pipeline.predict(frame).tolist()
        assert [next(p.decision for p in r.predictions if p.model_name == model.name) for r in results] == decisions


@given(records=st.lists(alert_features, min_size=1, max_size=6))
def test_p05_agreement_spread_and_disagreeing_models(scorer, records):
    for result in scorer.score(to_frame([adapt_record(r) for r in records])):
        decisions = [p.decision for p in result.predictions]
        probabilities = [p.probability for p in result.predictions]
        primary = next(p for p in result.predictions if p.model_name == "logistic_regression")
        assert result.models_agree == (len(set(decisions)) == 1)
        assert result.score_spread == max(probabilities) - min(probabilities)
        assert result.disagreeing_models == [p.model_name for p in result.predictions if p.decision != primary.decision]
        assert result.models_agree == (result.disagreeing_models == [])
