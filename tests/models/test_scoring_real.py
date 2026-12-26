"""Scoring with the three real artifacts (Requirements 2.4, 2.5, 3.5; task 9.1, 12)."""

from __future__ import annotations

import hashlib
import json

import pytest

from socmation.ml.disclosures import (
    MODEL_SCORE_EXPLANATION,
    assessment_indicators,
    decision_tree_dependency,
)
from socmation.ml.features import adapt_record, adapt_to_frame, to_frame
from socmation.ml.scoring import ModelScorer, ScoringContractError, model_set_id, positive_class_index
from tests.probes import EXPECTED_SCORES, MODEL_NAMES, PROBES, TOLERANCES, probe

pytestmark = pytest.mark.real_models


@pytest.fixture(scope="module")
def scorer(real_registry):
    return ModelScorer(real_registry)


def test_positive_class_column_is_taken_from_classes(real_registry):
    for model in real_registry.models():
        assert positive_class_index(model) == list(model.pipeline.named_steps["classifier"].classes_).index(1) == 1


def test_missing_positive_class_is_refused(real_registry, monkeypatch):
    model = real_registry.get("decision_tree")
    import numpy as np

    monkeypatch.setattr(model.pipeline.named_steps["classifier"], "classes_", np.array([0, 2]))
    with pytest.raises(ScoringContractError):
        positive_class_index(model)


@pytest.mark.parametrize("name", sorted(PROBES))
def test_probability_is_class_1_and_reproduces_m0_probes(scorer, name):
    (result,) = scorer.score(adapt_to_frame(PROBES[name]))
    by_model = {p.model_name: p for p in result.predictions}
    assert [p.model_name for p in result.predictions] == list(MODEL_NAMES)
    for model_name in MODEL_NAMES:
        assert abs(by_model[model_name].probability - EXPECTED_SCORES[name][model_name]) <= TOLERANCES[name]
    assert result.primary.model_name == "logistic_regression" and result.primary.is_primary
    assert sum(p.is_primary for p in result.predictions) == 1


def test_decision_is_predict_output_stored_separately(real_registry, scorer):
    frame = to_frame([adapt_record(PROBES[n]) for n in sorted(PROBES)])
    results = scorer.score(frame)
    for model in real_registry.models():
        expected = model.pipeline.predict(frame).tolist()
        assert [next(p.decision for p in r.predictions if p.model_name == model.name) for r in results] == expected


def test_agreement_spread_and_disagreement(scorer):
    (agree,) = scorer.score(adapt_to_frame(PROBES["A"]))
    assert agree.models_agree and agree.disagreeing_models == []
    probabilities = [p.probability for p in agree.predictions]
    assert agree.score_spread == max(probabilities) - min(probabilities)

    (disagree,) = scorer.score(adapt_to_frame(PROBES["D"]))  # LR 0.534 -> 1, DT/RF -> 0
    assert not disagree.models_agree
    assert disagree.disagreeing_models == ["decision_tree", "random_forest"]
    assert disagree.score_spread == pytest.approx(0.534 - 0.0136, abs=1e-3)

    (rf_agrees,) = scorer.score(adapt_to_frame(PROBES["E"]))  # LR 1, DT 0, RF 1
    assert rf_agrees.disagreeing_models == ["decision_tree"]


def test_batch_scores_equal_single_scores(scorer):
    records = [adapt_record(PROBES[n]) for n in sorted(PROBES)] + [adapt_record(probe("A", rule_id=None))]
    batch = scorer.score(to_frame(records))
    singles = [scorer.score(to_frame([r]))[0] for r in records]
    for b, s in zip(batch, singles):
        for pb, ps in zip(b.predictions, s.predictions):
            assert pb.decision == ps.decision and abs(pb.probability - ps.probability) <= 1e-12


def test_model_set_id_is_derived_from_pinned_hashes(real_registry, real_settings):
    expected = hashlib.sha256(
        json.dumps(
            {"primary": "logistic_regression", "artifacts": sorted([a.name, a.sha256] for a in real_settings.models.artifacts)},
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    assert model_set_id(real_registry) == expected
    for model in real_registry.models():
        assert model.sha256 == real_settings.models.artifact(model.name).sha256


def test_predictions_carry_artifact_hashes(real_registry, scorer):
    (result,) = scorer.score(adapt_to_frame(PROBES["A"]))
    assert {p.model_name: p.artifact_sha256 for p in result.predictions} == {m.name: m.sha256 for m in real_registry.models()}


def test_empty_frame_scores_nothing(scorer):
    assert scorer.score(adapt_to_frame(PROBES["A"]).iloc[0:0]) == []


# ----------------------------------------------------------------------------- disclosures (task 12)


def test_decision_tree_dependency_is_measured_from_the_artifact(real_registry):
    dependency = decision_tree_dependency(real_registry)
    assert dependency.top_feature == "categorical__decoder_web-accesslog"
    assert dependency.top_feature_share == pytest.approx(0.9943, abs=5e-4)
    assert "99.4" in dependency.statement and "decoder_web-accesslog" in dependency.statement


def test_disclosure_wording_never_claims_verified_maliciousness():
    text = MODEL_SCORE_EXPLANATION.lower()
    assert "not verified maliciousness" in text and "does not mean the activity is benign" in text
    ood = assessment_indicators(scoring_status="scored", in_distribution=False, models_agree=False)
    assert [i["code"] for i in ood["indicators"]] == ["out_of_distribution", "model_disagreement"]
    clean = assessment_indicators(scoring_status="scored", in_distribution=True, models_agree=True)
    assert clean["indicators"] == []
    blocked = assessment_indicators(scoring_status="not_scoreable", in_distribution=None, models_agree=None)
    assert [i["code"] for i in blocked["indicators"]] == ["not_scoreable"]
    for payload in (ood, clean, blocked):
        dumped = json.dumps(payload).lower()
        assert "confirmed malicious" not in dumped and "is malicious" not in dumped
