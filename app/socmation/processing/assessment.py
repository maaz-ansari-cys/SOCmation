"""Alert assessment service (tasks 9.1, 10.1, 11.1; Requirements 2.4, 2.5, 2.7, 3.1, 3.2, 10.1-10.4).

For every alert without an assessment for the current model set and
priority-config version, in batches:

1. **Scoreability.** An alert with a normalization issue on a model feature
   (``affects_scoring``), or whose values the M0 Feature Adapter rejects, is
   ``not_scoreable``. Its features are never sent to any model, not even as
   missing values.
2. **Coverage** (separately from prediction) against the primary pipeline's
   fitted imputer and encoder; OOD when coverage < 5.
3. **Prediction** by all three models: P(class 1) and predict() per model,
   agreement, spread and models disagreeing with the primary.
4. **Priority** from the explainable factors, and the review queue.
5. **Persist** the assessment and per-model predictions in one atomic
   transaction per batch. Alerts already assessed for this model set and
   configuration (for example by a concurrent run) are skipped.

Reads only operational alert fields; dataset labels are never queried.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from socmation.config.settings import PriorityConfig
from socmation.ml.coverage import CoverageAnalyzer
from socmation.ml.features import FeatureValidationError, adapt_record, to_frame
from socmation.ml.registry import ModelRegistry
from socmation.ml.scoring import ModelScorer, ScoringResult, model_set_id
from socmation.persistence.database import Database
from socmation.persistence.models import Alert
from socmation.persistence.repositories import AssessmentInput, AssessmentRepository, PredictionInput
from socmation.persistence.types import utc_now
from socmation.processing.prioritization import (
    NOT_SCOREABLE,
    SCORED,
    PriorityInput,
    prioritize,
    priority_config_version,
)

logger = logging.getLogger(__name__)


def adapter_input(alert: Alert) -> dict:
    """Map stored alert fields to the six model features (no dataset labels)."""
    return {
        "rule_level": alert.rule_level,
        "rule_id": alert.rule_id,
        "rule_groups": alert.rule_groups_json,
        "decoder": alert.decoder,
        "event_name": alert.rule_description,
        "protocol": alert.protocol,
    }


def _mitre_ids(alert: Alert) -> tuple[str, ...]:
    if not alert.mitre_ids_json:
        return ()
    try:
        values = json.loads(alert.mitre_ids_json)
    except json.JSONDecodeError:
        return ()
    return tuple(v for v in values if isinstance(v, str)) if isinstance(values, list) else ()


@dataclass
class AssessmentSummary:
    model_set_id: str
    priority_config_version: str
    assessed: int = 0
    scored: int = 0
    not_scoreable: int = 0
    out_of_distribution: int = 0
    models_disagree: int = 0
    skipped_already_assessed: int = 0
    batches: int = 0
    by_priority: Counter = field(default_factory=Counter)
    by_queue: Counter = field(default_factory=Counter)


class AlertAssessmentService:
    def __init__(
        self,
        database: Database,
        registry: ModelRegistry,
        priority_config: PriorityConfig,
        *,
        batch_size: int = 1000,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        registry.require_ready()
        self.database = database
        self.registry = registry
        self.priority_config = priority_config
        self.batch_size = batch_size
        self.clock = clock
        self.scorer = ModelScorer(registry)
        self.coverage = CoverageAnalyzer(registry.primary.pipeline)
        self.model_set_id = model_set_id(registry)
        self.config_version = priority_config_version(priority_config)
        self.primary_model = registry.config.primary

    # ------------------------------------------------------------------ public

    def assess_pending(self) -> AssessmentSummary:
        summary = AssessmentSummary(self.model_set_id, self.config_version)
        while True:
            with self.database.read() as session:
                alerts = AssessmentRepository(session).pending_alerts(
                    self.model_set_id, self.config_version, self.batch_size
                )
                issues = AssessmentRepository(session).scoring_issues_for([a.alert_uid for a in alerts])
            if not alerts:
                break
            items = self.assess_batch(alerts, issues)
            written = self._persist(items)
            summary.batches += 1
            summary.skipped_already_assessed += len(items) - len(written)
            for item in written:
                summary.assessed += 1
                summary.by_priority[item.priority] += 1
                summary.by_queue[item.queue] += 1
                if item.scoring_status == SCORED:
                    summary.scored += 1
                    summary.out_of_distribution += int(not item.in_distribution)
                    summary.models_disagree += int(not item.models_agree)
                else:
                    summary.not_scoreable += 1
            if len(written) == 0:
                break  # every pending alert was assessed concurrently; avoid looping
        logger.info(
            "Assessment finished: %d assessed (%d scored, %d not scoreable, %d out of distribution)",
            summary.assessed, summary.scored, summary.not_scoreable, summary.out_of_distribution,
        )
        return summary

    def assess_batch(self, alerts: list[Alert], scoring_issues: dict[str, list]) -> list[AssessmentInput]:
        """Compute assessments for alerts (pure with respect to the database)."""
        scoreable: list[tuple[Alert, dict]] = []
        results: dict[str, AssessmentInput] = {}
        for alert in alerts:
            reasons = [
                {
                    "source": "normalization_issue",
                    "field": issue.field,
                    "source_field": issue.source_field,
                    "code": issue.code,
                    "message": issue.message,
                }
                for issue in scoring_issues.get(alert.alert_uid, [])
            ]
            if not reasons:
                try:
                    scoreable.append((alert, adapt_record(adapter_input(alert))))
                    continue
                except FeatureValidationError as error:
                    reasons.append(
                        {"source": "adapter_rejection", "field": error.field, "code": "adapter_rejected", "message": str(error)}
                    )
            results[alert.alert_uid] = self._not_scoreable(alert, reasons)

        if scoreable:
            frame = to_frame([adapted for _, adapted in scoreable])
            coverage = self.coverage.analyze(frame)
            scores = self.scorer.score(frame)
            for (alert, _), cov, score in zip(scoreable, coverage, scores):
                results[alert.alert_uid] = self._scored(alert, cov, score)
        return [results[alert.alert_uid] for alert in alerts]

    # ------------------------------------------------------------------ internals

    def _not_scoreable(self, alert: Alert, reasons: list[dict]) -> AssessmentInput:
        priority = prioritize(
            PriorityInput(wazuh_severity=alert.rule_level, scoring_status=NOT_SCOREABLE, mitre_ids=_mitre_ids(alert)),
            self.priority_config,
            config_version=self.config_version,
        )
        return AssessmentInput(
            alert_uid=alert.alert_uid,
            scoring_status=NOT_SCOREABLE,
            not_scoreable_reasons_json=json.dumps(reasons),
            primary_model=self.primary_model,
            coverage=None,
            in_distribution=None,
            coverage_detail_json=None,
            models_agree=None,
            score_spread=None,
            disagreeing_models_json=None,
            wazuh_severity=alert.rule_level,
            priority=priority.priority,
            priority_points=priority.total_points,
            priority_breakdown_json=json.dumps(priority.breakdown()),
            queue=priority.queue,
        )

    def _scored(self, alert: Alert, coverage, score: ScoringResult) -> AssessmentInput:
        primary = score.primary
        priority = prioritize(
            PriorityInput(
                wazuh_severity=alert.rule_level,
                scoring_status=SCORED,
                in_distribution=coverage.in_distribution,
                primary_model=score.primary_model,
                primary_probability=primary.probability,
                primary_decision=primary.decision,
                models_agree=score.models_agree,
                mitre_ids=_mitre_ids(alert),
            ),
            self.priority_config,
            config_version=self.config_version,
        )
        return AssessmentInput(
            alert_uid=alert.alert_uid,
            scoring_status=SCORED,
            not_scoreable_reasons_json=None,
            primary_model=score.primary_model,
            coverage=coverage.coverage,
            in_distribution=coverage.in_distribution,
            coverage_detail_json=json.dumps(coverage.to_dict()),
            models_agree=score.models_agree,
            score_spread=score.score_spread,
            disagreeing_models_json=json.dumps(score.disagreeing_models),
            wazuh_severity=alert.rule_level,
            priority=priority.priority,
            priority_points=priority.total_points,
            priority_breakdown_json=json.dumps(priority.breakdown()),
            queue=priority.queue,
            predictions=tuple(
                PredictionInput(p.model_name, p.artifact_sha256, p.probability, p.decision, p.is_primary)
                for p in score.predictions
            ),
        )

    def _persist(self, items: list[AssessmentInput]) -> list[AssessmentInput]:
        """Write one batch atomically; skip alerts assessed meanwhile. Returns the items written."""
        with self.database.write() as session:
            repository = AssessmentRepository(session)
            existing = repository.existing_for([i.alert_uid for i in items], self.model_set_id, self.config_version)
            new = [i for i in items if i.alert_uid not in existing]
            repository.add_many(
                new,
                model_set_id=self.model_set_id,
                priority_config_version=self.config_version,
                assessed_at=self.clock(),
            )
        return new
