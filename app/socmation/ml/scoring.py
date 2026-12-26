"""Model scoring for the three trained pipelines (Requirements 2.4, 2.5, task 9.1).

For each model:

* ``probability`` is P(class 1). The column is chosen from the classifier's own
  ``classes_``, never assumed to be column 1.
* ``decision`` is the model's own ``predict()`` output, stored separately.

Across models:

* ``models_agree``: all three decisions are identical.
* ``score_spread``: max(probabilities) - min(probabilities).
* ``disagreeing_models``: models whose decision differs from the primary model.

Disagreement is informational. The model output is a dataset-informed
classification (class 1 = the training dataset's "attack-related" label), not
verified maliciousness or benignness.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

import numpy as np
import pandas as pd

from socmation.ml.registry import LoadedModel, ModelRegistry

POSITIVE_CLASS = 1


class ScoringContractError(RuntimeError):
    """A model does not expose the expected positive class or returns unusable output."""


@dataclass(frozen=True)
class ModelPrediction:
    model_name: str
    artifact_sha256: str
    probability: float  # P(class 1)
    decision: int  # predict()
    is_primary: bool


@dataclass(frozen=True)
class ScoringResult:
    predictions: tuple[ModelPrediction, ...]
    primary_model: str

    @property
    def primary(self) -> ModelPrediction:
        return next(p for p in self.predictions if p.is_primary)

    @property
    def models_agree(self) -> bool:
        return len({p.decision for p in self.predictions}) == 1

    @property
    def score_spread(self) -> float:
        values = [p.probability for p in self.predictions]
        return max(values) - min(values)

    @property
    def disagreeing_models(self) -> list[str]:
        primary = self.primary.decision
        return [p.model_name for p in self.predictions if p.decision != primary]


def model_set_id(registry: ModelRegistry) -> str:
    """Stable identifier of the exact artifacts in use and which one is primary."""
    payload = {
        "primary": registry.config.primary,
        "artifacts": sorted([m.name, m.sha256] for m in registry.models()),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def positive_class_index(model: LoadedModel) -> int:
    classes = [c.item() if isinstance(c, np.generic) else c for c in model.pipeline.named_steps["classifier"].classes_]
    if POSITIVE_CLASS not in classes:
        raise ScoringContractError(f"{model.name}: classes_ {classes} do not include {POSITIVE_CLASS}")
    return classes.index(POSITIVE_CLASS)


class ModelScorer:
    def __init__(self, registry: ModelRegistry) -> None:
        registry.require_ready()
        self.registry = registry
        self.models = registry.models()
        self.primary_name = registry.config.primary
        self._positive = {m.name: positive_class_index(m) for m in self.models}

    def score(self, frame: pd.DataFrame) -> list[ScoringResult]:
        """Score every row of an adapter-produced frame with all three models."""
        if frame.empty:
            return []
        columns: dict[str, tuple[np.ndarray, np.ndarray]] = {}
        for model in self.models:
            probabilities = model.pipeline.predict_proba(frame)[:, self._positive[model.name]]
            decisions = model.pipeline.predict(frame)
            if probabilities.shape != (len(frame),) or decisions.shape != (len(frame),):
                raise ScoringContractError(f"{model.name}: unexpected output shape")
            if not np.all(np.isfinite(probabilities)) or np.any((probabilities < 0) | (probabilities > 1)):
                raise ScoringContractError(f"{model.name}: probabilities outside [0, 1]")
            columns[model.name] = (probabilities, decisions)
        results = []
        for row in range(len(frame)):
            predictions = tuple(
                ModelPrediction(
                    model_name=model.name,
                    artifact_sha256=model.sha256,
                    probability=float(columns[model.name][0][row]),
                    decision=int(columns[model.name][1][row]),
                    is_primary=model.name == self.primary_name,
                )
                for model in self.models
            )
            results.append(ScoringResult(predictions, self.primary_name))
        return results
