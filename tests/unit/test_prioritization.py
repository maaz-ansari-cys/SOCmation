"""Prioritizer and priority configuration (Requirements 3.2, 10.1-10.4). No models or database."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from socmation.config.loader import load_settings
from socmation.config.settings import PriorityConfig
from socmation.processing.prioritization import (
    NOT_SCOREABLE,
    SCORED,
    PriorityInput,
    prioritize,
    priority_config_version,
)
from tests.conftest import CONFIG_PATH

CONFIG = PriorityConfig()


def scored(level, probability, *, in_distribution=True, agree=True, mitre=()):
    return PriorityInput(
        wazuh_severity=level, scoring_status=SCORED, in_distribution=in_distribution,
        primary_model="logistic_regression", primary_probability=probability,
        primary_decision=int(probability >= 0.5), models_agree=agree, mitre_ids=tuple(mitre),
    )


def factors(result):
    return {f.name: f for f in result.factors}


def test_shipped_config_equals_approved_defaults():
    assert load_settings(CONFIG_PATH).priority == PriorityConfig()
    assert [(b.min_level, b.points) for b in CONFIG.severity_bands] == [(0, 0), (4, 15), (7, 30), (10, 50), (12, 70)]
    assert (CONFIG.model_score_weight, CONFIG.mitre_technique_points) == (25, 5)
    assert CONFIG.thresholds.model_dump() == {"P1": 70, "P2": 50, "P3": 25}
    assert CONFIG.queues.model_dump() == {
        "P1": "case_candidate", "P2": "case_candidate", "P3": "triage_review", "P4": "low_priority_review",
    }
    assert CONFIG.not_scoreable_floor_queue == "triage_review"


@pytest.mark.parametrize(
    "level, expected", [(0, 0), (3, 0), (4, 15), (6, 15), (7, 30), (9, 30), (10, 50), (11, 50), (12, 70), (15, 70), (99, 70)]
)
def test_severity_bands(level, expected):
    assert factors(prioritize(scored(level, 0.0), CONFIG))["wazuh_severity"].points == expected


def test_documented_probe_examples():
    a = prioritize(scored(5, 0.9999), CONFIG)
    b = prioritize(scored(3, 0.004), CONFIG)
    d = prioritize(scored(10, 0.534, in_distribution=False, agree=False), CONFIG)
    assert (a.priority, a.queue) == ("P3", "triage_review") and a.total_points == pytest.approx(15 + 25 * 0.9999)
    assert (b.priority, b.queue) == ("P4", "low_priority_review")
    assert (d.priority, d.queue, d.total_points) == ("P2", "case_candidate", 50.0)


def test_model_factor_applies_only_in_distribution():
    inside = factors(prioritize(scored(5, 0.8), CONFIG))["model_score"]
    outside = factors(prioritize(scored(5, 0.8, in_distribution=False), CONFIG))["model_score"]
    assert inside.applied and inside.points == pytest.approx(20.0)
    assert not outside.applied and outside.points == 0.0 and "out of distribution" in outside.reason
    assert outside.inputs["primary_probability"] == 0.8  # shown, not used


def test_disagreement_is_informational_and_keeps_primary_factor():
    agree = prioritize(scored(5, 0.9, agree=True), CONFIG)
    disagree = prioritize(scored(5, 0.9, agree=False), CONFIG)
    assert agree.total_points == disagree.total_points and agree.priority == disagree.priority
    model = factors(disagree)["model_score"]
    assert model.applied and "disagree" in model.reason and model.inputs["models_agree"] is False


def test_where_the_model_factor_can_and_cannot_reach_p1():
    # Below rule level 10 the maximum is 30 + 25 + 5 = 60: the model cannot produce P1.
    below = prioritize(scored(9, 1.0, mitre=["T1110"]), CONFIG)
    assert below.total_points == 60 and below.priority == "P2"
    # At level 10-11 (50 points) an in-distribution score >= 0.8 reaches the P1 threshold of 70.
    assert prioritize(scored(10, 0.8), CONFIG).priority == "P1"
    assert prioritize(scored(10, 0.79), CONFIG).priority == "P2"
    assert prioritize(scored(10, 1.0, in_distribution=False), CONFIG).priority == "P2"
    # Level 12+ is P1 from severity alone.
    assert prioritize(scored(12, 0.0), CONFIG).priority == "P1"


def test_mitre_factor():
    with_mitre = factors(prioritize(scored(0, 0.0, mitre=["T1190"]), CONFIG))["mitre_technique"]
    without = factors(prioritize(scored(0, 0.0), CONFIG))["mitre_technique"]
    assert (with_mitre.applied, with_mitre.points) == (True, 5.0) and with_mitre.inputs == {"mitre_ids": ["T1190"]}
    assert (without.applied, without.points) == (False, 0.0)


def test_unavailable_factors_are_explicit_and_zero():
    result = prioritize(scored(5, 0.5), CONFIG)
    for name in ("asset_criticality", "group_size"):
        factor = factors(result)[name]
        assert (factor.available, factor.applied, factor.points) == (False, False, 0.0)
        assert "no priority weight has been approved" in factor.reason and "0 points" in factor.reason


def test_not_scoreable_uses_severity_only_and_triage_floor():
    low = prioritize(PriorityInput(wazuh_severity=None, scoring_status=NOT_SCOREABLE), CONFIG)
    assert (low.priority, low.queue) == ("P4", "triage_review") and "not scoreable" in low.queue_reason
    model = factors(low)["model_score"]
    assert not model.applied and model.points == 0.0 and "not scoreable" in model.reason
    assert factors(low)["wazuh_severity"].inputs == {"rule_level": None}
    high = prioritize(PriorityInput(wazuh_severity=12, scoring_status=NOT_SCOREABLE), CONFIG)
    assert (high.priority, high.queue) == ("P1", "case_candidate")
    mid = prioritize(PriorityInput(wazuh_severity=7, scoring_status=NOT_SCOREABLE), CONFIG)
    assert (mid.priority, mid.queue) == ("P3", "triage_review")


def test_breakdown_is_complete_and_reconstructs_total():
    result = prioritize(scored(7, 0.6, mitre=["T1"]), CONFIG)
    breakdown = result.breakdown()
    assert [f["name"] for f in breakdown["factors"]] == [
        "wazuh_severity", "model_score", "mitre_technique", "asset_criticality", "group_size",
    ]
    assert sum(f["points"] for f in breakdown["factors"]) == breakdown["total_points"] == result.total_points
    assert breakdown["priority"] == result.priority and breakdown["queue"] == result.queue
    assert breakdown["config_version"] == priority_config_version(CONFIG)
    assert breakdown["thresholds"] == {"P1": 70, "P2": 50, "P3": 25}


def test_threshold_boundaries():
    config = PriorityConfig(model_score_weight=0, mitre_technique_points=0)
    for level, expected in [(12, "P1"), (10, "P2"), (7, "P3"), (4, "P4")]:
        assert prioritize(scored(level, 0.0), config).priority == expected
    exact = PriorityConfig(severity_bands=[{"min_level": 0, "points": 0}, {"min_level": 1, "points": 25}])
    assert prioritize(scored(1, 0.0), exact).priority == "P3"
    assert prioritize(scored(0, 0.0), exact).priority == "P4"


def test_invalid_inputs_are_refused():
    with pytest.raises(ValueError):
        PriorityInput(wazuh_severity=5, scoring_status="maybe")
    with pytest.raises(ValueError):
        PriorityInput(wazuh_severity=5, scoring_status=SCORED, in_distribution=True)
    with pytest.raises(ValueError):
        PriorityInput(wazuh_severity=5, scoring_status=NOT_SCOREABLE, primary_probability=0.5)


# ----------------------------------------------------------------------------- config validation and versioning


@pytest.mark.parametrize(
    "overrides",
    [
        {"severity_bands": [{"min_level": 1, "points": 0}]},
        {"severity_bands": [{"min_level": 0, "points": 10}, {"min_level": 5, "points": 5}]},
        {"severity_bands": [{"min_level": 0, "points": 0}, {"min_level": 0, "points": 5}]},
        {"severity_bands": []},
        {"thresholds": {"P1": 50, "P2": 50, "P3": 25}},
        {"thresholds": {"P1": 70, "P2": 20, "P3": 25}},
        {"model_score_weight": -1},
        {"queues": {"P1": "", "P2": "a", "P3": "b", "P4": "c"}},
        {"unknown_factor": 3},
    ],
)
def test_invalid_priority_configs_are_rejected(overrides):
    with pytest.raises(ValidationError):
        PriorityConfig(**overrides)


def test_config_version_is_stable_and_changes_with_values():
    assert priority_config_version(PriorityConfig()) == priority_config_version(PriorityConfig())
    assert priority_config_version(load_settings(CONFIG_PATH).priority) == priority_config_version(PriorityConfig())
    assert priority_config_version(PriorityConfig(model_score_weight=20)) != priority_config_version(PriorityConfig())
    assert len(priority_config_version(PriorityConfig())) == 64
