"""Model disclosures for the UI layer (Requirements 3.3, 3.4, 3.5, task 12).

Fixed wording plus indicator data. Nothing here presents a model output as
verified maliciousness or benignness.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from socmation.ml.registry import ModelRegistry

MODEL_SCORE_LABEL = "Model score (dataset-informed)"
MODEL_SCORE_EXPLANATION = (
    "Probability of class 1, which in the training dataset means the alert resembled alerts labelled "
    "'attack-related'. It is a dataset-informed classification, not verified maliciousness. "
    "A low score does not mean the activity is benign."
)
MODEL_DECISION_EXPLANATION = (
    "Class decision from the model's own predict(): 1 = resembles the training dataset's 'attack-related' "
    "label, 0 = resembles its 'false positive' label. Not a verdict on the alert."
)
OOD_LABEL = "Out of distribution"
OOD_EXPLANATION = (
    "At least one categorical feature of this alert was not seen in the models' training data, so the model "
    "score is unreliable. It is shown for reference and excluded from the priority calculation."
)
NOT_SCOREABLE_LABEL = "Not scoreable"
NOT_SCOREABLE_EXPLANATION = (
    "One or more model features could not be converted from the source record. The alert was not sent to the "
    "models; it is routed for analyst triage."
)
DISAGREEMENT_EXPLANATION = (
    "The three models reached different class decisions. Logistic Regression remains the primary model; "
    "disagreement is shown for information and does not change the priority."
)
DATASET_DEPENDENCY_NOTE = (
    "The models were trained on a single dataset (31 Wazuh rule IDs, 12 decoders). Behaviour on other "
    "environments has not been validated."
)


@dataclass(frozen=True)
class FeatureDependency:
    model_name: str
    top_feature: str
    top_feature_share: float
    statement: str


def decision_tree_dependency(registry: ModelRegistry, model_name: str = "decision_tree") -> FeatureDependency:
    """Measure the Decision Tree's dominant encoded feature from the artifact itself (Requirement 3.5)."""
    pipeline = registry.get(model_name).pipeline
    names = list(pipeline.named_steps["preprocessor"].get_feature_names_out())
    importances = pipeline.named_steps["classifier"].feature_importances_
    total = float(importances.sum())
    index = int(importances.argmax())
    share = float(importances[index]) / total if total else 0.0
    feature = names[index]
    statement = (
        f"The Decision Tree derives {share:.2%} of its feature importance from '{feature}'. Its output is close to "
        "a lookup on that single value and should not be generalised beyond the training dataset."
    )
    return FeatureDependency(model_name, feature, share, statement)


def assessment_indicators(*, scoring_status: str, in_distribution: bool | None, models_agree: bool | None) -> dict[str, Any]:
    """Indicator data for one assessment, ready for the UI."""
    indicators: list[dict[str, str]] = []
    if scoring_status == "not_scoreable":
        indicators.append({"code": "not_scoreable", "label": NOT_SCOREABLE_LABEL, "explanation": NOT_SCOREABLE_EXPLANATION})
    else:
        if in_distribution is False:
            indicators.append({"code": "out_of_distribution", "label": OOD_LABEL, "explanation": OOD_EXPLANATION})
        if models_agree is False:
            indicators.append({"code": "model_disagreement", "label": "Models disagree", "explanation": DISAGREEMENT_EXPLANATION})
    return {
        "model_score_label": MODEL_SCORE_LABEL,
        "model_score_explanation": MODEL_SCORE_EXPLANATION,
        "model_decision_explanation": MODEL_DECISION_EXPLANATION,
        "indicators": indicators,
        "dataset_dependency": DATASET_DEPENDENCY_NOTE,
    }
