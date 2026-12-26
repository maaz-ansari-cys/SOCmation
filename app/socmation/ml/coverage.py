"""Vocabulary Coverage and out-of-distribution classification (Requirement 3.1, task 10.1).

Coverage is computed separately from prediction, from the primary pipeline's
own fitted preprocessing, so it reflects what the model actually receives:

1. The categorical branch's fitted steps before the encoder (here the
   ``SimpleImputer``) are applied to the adapted features. Missing values are
   therefore filled exactly as the pipeline fills them; nothing is hard-coded.
2. Each resulting value is classified against the fitted ``OneHotEncoder``:

   * ``known``      - a category with its own encoder column;
   * ``infrequent`` - a training category grouped by the encoder's
     ``min_frequency`` mechanism into the shared infrequent column;
   * ``unseen``     - not a training category; with ``handle_unknown="ignore"``
     it encodes as all zeros.

Coverage = number of the five categorical features that are ``known`` or
``infrequent``. An alert is in-distribution only when coverage is 5.

A missing ``rule_id`` is always ``unseen`` (out-of-vocabulary), even if the
imputer's fill value were a training category. Invalid values never reach this
module: such alerts are not scoreable and are not analysed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from socmation.ml.features import FEATURE_ORDER, is_null

KNOWN = "known"
INFREQUENT = "infrequent"
UNSEEN = "unseen"
ALWAYS_OOV_WHEN_MISSING: tuple[str, ...] = ("rule_id",)


@dataclass(frozen=True)
class FeatureCoverage:
    feature: str
    status: str  # known | infrequent | unseen
    missing: bool  # the adapted input value was null
    value_seen: str  # repr of the value after the pipeline's imputation
    note: str | None = None

    @property
    def covered(self) -> bool:
        return self.status in (KNOWN, INFREQUENT)


@dataclass(frozen=True)
class CoverageResult:
    coverage: int
    categorical_count: int
    features: tuple[FeatureCoverage, ...]
    numeric_imputed: tuple[str, ...] = field(default_factory=tuple)

    @property
    def in_distribution(self) -> bool:
        return self.coverage == self.categorical_count

    def names(self, status: str) -> list[str]:
        return [f.feature for f in self.features if f.status == status]

    def to_dict(self) -> dict[str, Any]:
        return {
            "coverage": self.coverage,
            "categorical_features": self.categorical_count,
            "in_distribution": self.in_distribution,
            "known": self.names(KNOWN),
            "infrequent": self.names(INFREQUENT),
            "unseen": self.names(UNSEEN),
            "missing": [f.feature for f in self.features if f.missing],
            "numeric_imputed": list(self.numeric_imputed),
            "features": {
                f.feature: {"status": f.status, "missing": f.missing, "value_seen": f.value_seen, "note": f.note}
                for f in self.features
            },
        }


@dataclass(frozen=True)
class _CategoricalBranch:
    columns: tuple[str, ...]
    before_encoder: Pipeline | None
    encoder: OneHotEncoder


class CoverageAnalyzer:
    """Coverage against one fitted pipeline (the primary model)."""

    def __init__(self, pipeline: Pipeline) -> None:
        preprocessor = pipeline.named_steps["preprocessor"]
        branches: list[_CategoricalBranch] = []
        numeric: list[str] = []
        for _name, transformer, columns in preprocessor.transformers_:
            if transformer in ("drop", "passthrough") or not len(columns):
                continue
            encoder = transformer.steps[-1][1] if isinstance(transformer, Pipeline) else transformer
            if isinstance(encoder, OneHotEncoder):
                before = transformer[:-1] if isinstance(transformer, Pipeline) and len(transformer.steps) > 1 else None
                branches.append(_CategoricalBranch(tuple(columns), before, encoder))
            else:
                numeric.extend(columns)
        if not branches:
            raise ValueError("pipeline has no one-hot encoded categorical branch")
        self._branches = branches
        self._numeric = tuple(numeric)
        self.categorical_features = tuple(c for b in branches for c in b.columns)
        self._vocab: dict[str, tuple[set, set]] = {}
        for branch in branches:
            infrequent_all = getattr(branch.encoder, "infrequent_categories_", None)
            for i, column in enumerate(branch.columns):
                categories = set(branch.encoder.categories_[i].tolist())
                infrequent = infrequent_all[i] if infrequent_all is not None else None
                rare = set(infrequent.tolist()) if infrequent is not None else set()
                self._vocab[column] = (categories - rare, rare)

    def vocabulary(self, feature: str) -> tuple[frozenset, frozenset]:
        """(categories with their own column, categories grouped as infrequent)."""
        own, rare = self._vocab[feature]
        return frozenset(own), frozenset(rare)

    def analyze(self, frame: pd.DataFrame) -> list[CoverageResult]:
        """Coverage for every row of an adapter-produced frame (columns in FEATURE_ORDER)."""
        if list(frame.columns) != list(FEATURE_ORDER):
            raise ValueError("frame must come from the Feature Adapter")
        if frame.empty:
            return []
        per_feature: dict[str, list[FeatureCoverage]] = {}
        for branch in self._branches:
            subset = frame[list(branch.columns)]
            seen = branch.before_encoder.transform(subset) if branch.before_encoder is not None else subset.to_numpy()
            seen = np.asarray(seen, dtype=object)
            for i, column in enumerate(branch.columns):
                own, rare = self._vocab[column]
                results = []
                for row, value in enumerate(seen[:, i]):
                    missing = is_null(subset.iloc[row, i])
                    status, note = self._classify(column, value, missing, own, rare)
                    results.append(FeatureCoverage(column, status, missing, repr(value), note))
                per_feature[column] = results
        numeric_missing = {c: frame[c].isna().tolist() for c in self._numeric}
        out = []
        for row in range(len(frame)):
            features = tuple(per_feature[c][row] for c in self.categorical_features)
            out.append(
                CoverageResult(
                    coverage=sum(f.covered for f in features),
                    categorical_count=len(features),
                    features=features,
                    numeric_imputed=tuple(c for c in self._numeric if numeric_missing[c][row]),
                )
            )
        return out

    @staticmethod
    def _classify(column: str, value: Any, missing: bool, own: set, rare: set) -> tuple[str, str | None]:
        if missing and column in ALWAYS_OOV_WHEN_MISSING:
            return UNSEEN, "missing rule_id is always out-of-vocabulary"
        try:
            if value in own:
                return KNOWN, "missing value filled by the pipeline imputer" if missing else None
            if value in rare:
                return INFREQUENT, "grouped into the encoder's infrequent category"
        except TypeError:  # unhashable value: cannot be a category
            pass
        return UNSEEN, "not a training category; encoded as all zeros" if not missing else "imputed value is not a training category"
