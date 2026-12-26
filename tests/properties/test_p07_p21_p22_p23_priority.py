"""Prioritization properties 7, 21, 22 and 23 (pure; random valid configurations).

Property 7: For any out-of-distribution alert, the computed Priority equals the
Priority computed with the Model Score factor set to zero.
Validates: Requirements 3.2

Property 21: The Prioritizer returns a Priority in {P1..P4} and a factor
breakdown whose contributions reconstruct the computed score.
Validates: Requirements 10.1

Property 22: For two alerts identical except for Wazuh Severity, the higher
severity receives a Priority at least as high.
Validates: Requirements 10.2

Property 23: Every prioritized alert is routed to exactly the queue mapped to its
Priority (not-scoreable P4 alerts to the configured triage floor), and routing
never closes an alert.
Validates: Requirements 10.4
"""

from __future__ import annotations

from dataclasses import replace

from hypothesis import given
from hypothesis import strategies as st

from socmation.processing.prioritization import NOT_SCOREABLE, SCORED, prioritize, priority_for_points
from tests.properties.m2_strategies import priority_configs, priority_inputs

RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


@given(config=priority_configs(), item=priority_inputs(scoring_status=SCORED, in_distribution=False))
def test_p07_ood_priority_equals_priority_without_model_factor(config, item):
    actual = prioritize(item, config)
    without_model = prioritize(item, config.model_copy(update={"model_score_weight": 0}))
    other_probability = prioritize(replace(item, primary_probability=1.0 - item.primary_probability), config)
    assert actual.priority == without_model.priority == other_probability.priority
    assert actual.total_points == without_model.total_points == other_probability.total_points
    assert {f.name: f for f in actual.factors}["model_score"].points == 0.0


@given(config=priority_configs(), item=priority_inputs())
def test_p21_breakdown_reconstructs_total(config, item):
    result = prioritize(item, config)
    breakdown = result.breakdown()
    total = 0.0
    for factor in breakdown["factors"]:
        assert factor["points"] >= 0
        total += factor["points"]
    assert total == result.total_points == breakdown["total_points"]
    assert result.priority in RANK and result.priority == priority_for_points(result.total_points, config)
    assert {f["name"] for f in breakdown["factors"] if not f["available"]} == {"asset_criticality", "group_size"}
    assert all(f["points"] == 0 for f in breakdown["factors"] if not f["available"])


@given(
    config=priority_configs(),
    levels=st.tuples(st.integers(0, 20), st.integers(0, 20)).map(sorted),
    status=st.sampled_from([SCORED, NOT_SCOREABLE]),
    data=st.data(),
)
def test_p22_priority_monotonic_in_wazuh_severity(config, levels, status, data):
    low_level, high_level = levels
    base = data.draw(priority_inputs(scoring_status=status, wazuh_severity=low_level))
    low = prioritize(base, config)
    high = prioritize(replace(base, wazuh_severity=high_level), config)
    assert RANK[high.priority] <= RANK[low.priority]
    assert high.total_points >= low.total_points


@given(config=priority_configs(), item=priority_inputs())
def test_p23_routing_is_total_and_never_closes(config, item):
    result = prioritize(item, config)
    if item.scoring_status == NOT_SCOREABLE and result.priority == "P4":
        assert result.queue == config.not_scoreable_floor_queue
    else:
        assert result.queue == config.queues.for_priority(result.priority)
    allowed = set(config.queues.model_dump().values()) | {config.not_scoreable_floor_queue}
    assert result.queue in allowed
    assert "close" not in result.queue.lower() and "close" not in result.queue_reason.lower()
