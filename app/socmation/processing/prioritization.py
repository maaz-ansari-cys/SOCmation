"""Explainable additive prioritization (Requirements 3.2, 10.1-10.4, task 11.1).

``prioritize`` is a pure function of a ``PriorityInput`` and a ``PriorityConfig``.

Factors, in a fixed order, each recorded with its points and inputs:

1. ``wazuh_severity``: points of the severity band containing the Wazuh rule level.
2. ``model_score``: ``model_score_weight x`` primary-model P(class 1), applied only
   when the alert is scoreable **and** in-distribution. Otherwise 0, with the reason.
   Model disagreement is recorded but does not change this factor.
3. ``mitre_technique``: fixed points when the alert carries a MITRE technique.
4. ``asset_criticality`` and ``group_size``: the underlying enrichment and
   correlation data may exist since M3, but no priority weights have been
   approved, so both are marked unavailable and always contribute 0 points.

Total = sum of factor points in that order. Thresholds map the total to P1-P4.
Queues map priorities to review queues; a not-scoreable alert that would land in
P4 goes to ``not_scoreable_floor_queue``. Nothing is ever closed.

Wazuh severity, model probability, model decision, coverage, OOD status and
priority are separate inputs and outputs; none is substituted for another.
Dataset labels are not an input.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from socmation.config.settings import PriorityConfig

SCORED = "scored"
NOT_SCOREABLE = "not_scoreable"


def priority_config_version(config: PriorityConfig) -> str:
    """Content hash of the priority configuration; any change gives a new version."""
    canonical = json.dumps(config.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PriorityInput:
    wazuh_severity: int | None
    scoring_status: str  # scored | not_scoreable
    in_distribution: bool | None = None
    primary_model: str | None = None
    primary_probability: float | None = None
    primary_decision: int | None = None
    models_agree: bool | None = None
    mitre_ids: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.scoring_status not in (SCORED, NOT_SCOREABLE):
            raise ValueError(f"invalid scoring_status {self.scoring_status!r}")
        if self.scoring_status == SCORED and (self.in_distribution is None or self.primary_probability is None):
            raise ValueError("a scored alert needs in_distribution and primary_probability")
        if self.scoring_status == NOT_SCOREABLE and self.primary_probability is not None:
            raise ValueError("a not-scoreable alert has no model probability")


@dataclass(frozen=True)
class Factor:
    name: str
    available: bool
    applied: bool
    points: float
    reason: str
    inputs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "applied": self.applied,
            "points": self.points,
            "reason": self.reason,
            "inputs": self.inputs,
        }


@dataclass(frozen=True)
class PriorityResult:
    priority: str
    total_points: float
    factors: tuple[Factor, ...]
    queue: str
    queue_reason: str
    config_version: str
    thresholds: dict[str, float]

    def breakdown(self) -> dict[str, Any]:
        return {
            "config_version": self.config_version,
            "factors": [f.to_dict() for f in self.factors],
            "total_points": self.total_points,
            "thresholds": self.thresholds,
            "priority": self.priority,
            "queue": self.queue,
            "queue_reason": self.queue_reason,
        }


def _severity_factor(level: int | None, config: PriorityConfig) -> Factor:
    if level is None:
        return Factor("wazuh_severity", True, False, 0.0, "Wazuh rule level missing or invalid; 0 points", {"rule_level": None})
    band = config.severity_bands[0]
    for candidate in config.severity_bands:
        if level >= candidate.min_level:
            band = candidate
    return Factor(
        "wazuh_severity",
        True,
        True,
        float(band.points),
        f"rule level {level} is in the band starting at level {band.min_level}",
        {"rule_level": level, "band_min_level": band.min_level},
    )


def _model_factor(item: PriorityInput, config: PriorityConfig) -> Factor:
    inputs = {
        "primary_model": item.primary_model,
        "primary_probability": item.primary_probability,
        "primary_decision": item.primary_decision,
        "weight": config.model_score_weight,
        "in_distribution": item.in_distribution,
        "models_agree": item.models_agree,
    }
    if item.scoring_status == NOT_SCOREABLE:
        return Factor("model_score", True, False, 0.0, "not scoreable: invalid model feature; models were not run", inputs)
    if not item.in_distribution:
        return Factor(
            "model_score", True, False, 0.0, "out of distribution: model score shown but excluded from priority", inputs
        )
    points = config.model_score_weight * float(item.primary_probability)
    reason = "in distribution: weight x primary-model probability of class 1"
    if item.models_agree is False:
        reason += "; models disagree (informational, primary model used)"
    return Factor("model_score", True, True, points, reason, inputs)


def _mitre_factor(item: PriorityInput, config: PriorityConfig) -> Factor:
    if item.mitre_ids:
        return Factor(
            "mitre_technique", True, True, float(config.mitre_technique_points), "MITRE technique present",
            {"mitre_ids": list(item.mitre_ids)},
        )
    return Factor("mitre_technique", True, False, 0.0, "no MITRE technique on the alert", {"mitre_ids": []})


_UNAVAILABLE = (
    Factor(
        "asset_criticality", False, False, 0.0,
        "asset enrichment data may be available (M3), but no priority weight has been approved; 0 points",
    ),
    Factor(
        "group_size", False, False, 0.0,
        "correlation group data may be available (M3), but no priority weight has been approved; 0 points",
    ),
)


def priority_for_points(total: float, config: PriorityConfig) -> str:
    thresholds = config.thresholds
    if total >= thresholds.P1:
        return "P1"
    if total >= thresholds.P2:
        return "P2"
    if total >= thresholds.P3:
        return "P3"
    return "P4"


def prioritize(item: PriorityInput, config: PriorityConfig, *, config_version: str | None = None) -> PriorityResult:
    factors = (
        _severity_factor(item.wazuh_severity, config),
        _model_factor(item, config),
        _mitre_factor(item, config),
        *_UNAVAILABLE,
    )
    total = 0.0
    for factor in factors:
        total += factor.points
    priority = priority_for_points(total, config)
    queue = config.queues.for_priority(priority)
    queue_reason = f"queue configured for {priority}"
    if item.scoring_status == NOT_SCOREABLE and priority == "P4":
        queue = config.not_scoreable_floor_queue
        queue_reason = "not scoreable: routed to the analyst triage floor instead of the P4 queue"
    return PriorityResult(
        priority=priority,
        total_points=total,
        factors=factors,
        queue=queue,
        queue_reason=queue_reason,
        config_version=config_version or priority_config_version(config),
        thresholds=config.thresholds.model_dump(),
    )
