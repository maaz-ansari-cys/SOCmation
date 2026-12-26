"""Model registry and feature adaptation for the three trained pipelines."""

from socmation.ml.features import (
    FEATURE_ORDER,
    AdaptationResult,
    FeatureValidationError,
    Rejection,
    adapt_batch,
    adapt_record,
    adapt_to_frame,
    is_null,
    to_frame,
)
from socmation.ml.registry import (
    ArtifactStatus,
    FeatureContractError,
    LoadedModel,
    ModelIntegrityError,
    ModelLoadError,
    ModelRegistry,
    ModelsNotReadyError,
    RuntimeVersionError,
)

__all__ = [
    "FEATURE_ORDER",
    "AdaptationResult",
    "ArtifactStatus",
    "FeatureContractError",
    "FeatureValidationError",
    "LoadedModel",
    "ModelIntegrityError",
    "ModelLoadError",
    "ModelRegistry",
    "ModelsNotReadyError",
    "Rejection",
    "RuntimeVersionError",
    "adapt_batch",
    "adapt_record",
    "adapt_to_frame",
    "is_null",
    "to_frame",
]
