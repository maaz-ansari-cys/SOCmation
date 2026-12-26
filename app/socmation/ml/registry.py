"""Model Registry: fail-closed loading of the trained pipelines (Requirements 1.1-1.5).

Order of checks, before any artifact is usable:

1. The installed scikit-learn version must equal the configured version. This is
   checked before anything is unpickled.
2. Each file is read once, in binary read-only mode, and its SHA-256 is compared
   with the pinned value. A mismatching file is never unpickled.
3. The object is unpickled from the same bytes that were hashed, so the file
   cannot change between the check and the load. A scikit-learn
   ``InconsistentVersionWarning`` during the load is a refusal.
4. The object must be a ``Pipeline`` with ``preprocessor`` and ``classifier``
   steps, input features equal to the configured order, and classes ``[0, 1]``.

The registry never writes to the models directory. joblib uses pickle, which can
run code; the hash check is what makes loading these files acceptable.
"""

from __future__ import annotations

import hashlib
import io
import logging
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import sklearn
from sklearn.exceptions import InconsistentVersionWarning
from sklearn.pipeline import Pipeline

from socmation.config.settings import ModelArtifactConfig, ModelsConfig
from socmation.ml.features import FEATURE_ORDER

logger = logging.getLogger(__name__)

EXPECTED_STEPS: tuple[str, ...] = ("preprocessor", "classifier")
EXPECTED_CLASSES: list[int] = [0, 1]


class ModelLoadError(Exception):
    """Base class for model loading failures."""


class RuntimeVersionError(ModelLoadError):
    """The installed scikit-learn version differs from the pinned version."""


class ModelIntegrityError(ModelLoadError):
    """An artifact is missing, unreadable, or its SHA-256 does not match."""


class FeatureContractError(ModelLoadError):
    """A loaded object does not match the expected pipeline contract."""


class ModelsNotReadyError(ModelLoadError):
    """Inference was requested while one or more models failed to load."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def installed_sklearn_version() -> str:
    return sklearn.__version__


def check_runtime_version(expected: str) -> None:
    actual = installed_sklearn_version()
    if actual != expected:
        raise RuntimeVersionError(
            f"scikit-learn {actual} is installed but the models require scikit-learn {expected}"
        )


@dataclass(frozen=True)
class ArtifactStatus:
    name: str
    path: Path
    expected_sha256: str
    actual_sha256: str | None
    is_primary: bool
    loaded: bool
    error: str | None = None
    error_type: str | None = None
    load_warnings: tuple[str, ...] = ()

    @property
    def hash_matches(self) -> bool:
        return self.actual_sha256 is not None and self.actual_sha256 == self.expected_sha256


@dataclass(frozen=True)
class LoadedModel:
    name: str
    path: Path
    sha256: str
    pipeline: Pipeline
    is_primary: bool

    @property
    def feature_names(self) -> list[str]:
        return [str(name) for name in self.pipeline.feature_names_in_]

    @property
    def classes(self) -> list[int]:
        return [int(c) for c in self.pipeline.named_steps["classifier"].classes_]


def _check_contract(obj: Any, expected_features: list[str], name: str) -> Pipeline:
    if not isinstance(obj, Pipeline):
        raise FeatureContractError(f"{name}: expected a sklearn Pipeline, got {type(obj).__name__}")
    steps = tuple(step_name for step_name, _ in obj.steps)
    if steps != EXPECTED_STEPS:
        raise FeatureContractError(f"{name}: expected pipeline steps {list(EXPECTED_STEPS)}, got {list(steps)}")
    names = getattr(obj, "feature_names_in_", None)
    if names is None:
        raise FeatureContractError(f"{name}: pipeline does not record its input feature names")
    actual_features = [str(n) for n in names]
    if actual_features != expected_features:
        raise FeatureContractError(
            f"{name}: input features {actual_features} differ from expected {expected_features}"
        )
    classes = getattr(obj.named_steps["classifier"], "classes_", None)
    if classes is None or [int(c) for c in classes] != EXPECTED_CLASSES:
        raise FeatureContractError(f"{name}: classifier classes {classes!r} differ from {EXPECTED_CLASSES}")
    return obj


def load_artifact(
    artifact: ModelArtifactConfig, directory: Path, expected_features: list[str]
) -> tuple[Pipeline, str, tuple[str, ...]]:
    """Verify and load one artifact. Returns (pipeline, sha256, non-fatal warnings)."""
    path = directory / artifact.filename
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        raise ModelIntegrityError(f"{artifact.name}: cannot read {path}: {exc.strerror or exc}") from None
    actual = sha256_bytes(data)
    if actual != artifact.sha256:
        raise ModelIntegrityError(
            f"{artifact.name}: SHA-256 mismatch for {path.name} (expected {artifact.sha256}, actual {actual})"
        )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        obj = joblib.load(io.BytesIO(data))
    version_warnings = [w for w in caught if issubclass(w.category, InconsistentVersionWarning)]
    if version_warnings:
        raise RuntimeVersionError(f"{artifact.name}: {version_warnings[0].message}")
    other = tuple(f"{w.category.__name__}: {w.message}" for w in caught)
    return _check_contract(obj, expected_features, artifact.name), actual, other


@dataclass
class ModelRegistry:
    config: ModelsConfig
    statuses: dict[str, ArtifactStatus] = field(default_factory=dict)
    _models: dict[str, LoadedModel] = field(default_factory=dict)

    @classmethod
    def load(cls, config: ModelsConfig) -> "ModelRegistry":
        """Load every configured artifact.

        Raises ``RuntimeVersionError`` or ``FeatureContractError`` for problems that
        affect every artifact (wrong scikit-learn version, configured feature order
        differing from the adapter). Per-artifact failures are recorded in
        ``statuses`` and logged; the registry is then not ready.
        """
        expected_features = list(config.expected_features)
        if expected_features != list(FEATURE_ORDER):
            raise FeatureContractError(
                f"configured expected_features {expected_features} differ from the adapter order {list(FEATURE_ORDER)}"
            )
        try:
            check_runtime_version(config.expected_sklearn_version)
        except RuntimeVersionError as exc:
            logger.error("Model loading refused: %s", exc)
            raise
        registry = cls(config)
        directory = Path(config.directory)
        for artifact in config.artifacts:
            path = directory / artifact.filename
            is_primary = artifact.name == config.primary
            try:
                pipeline, digest, other_warnings = load_artifact(artifact, directory, expected_features)
            except ModelLoadError as exc:
                logger.error("Model %s refused: %s", artifact.name, exc)
                actual = None
                if isinstance(exc, ModelIntegrityError) and path.is_file():
                    actual = _hash_file_quietly(path)
                elif not isinstance(exc, ModelIntegrityError):
                    actual = artifact.sha256
                registry.statuses[artifact.name] = ArtifactStatus(
                    artifact.name, path, artifact.sha256, actual, is_primary, False, str(exc), type(exc).__name__
                )
                continue
            for message in other_warnings:
                logger.warning("Model %s emitted a warning while loading: %s", artifact.name, message)
            registry._models[artifact.name] = LoadedModel(artifact.name, path, digest, pipeline, is_primary)
            registry.statuses[artifact.name] = ArtifactStatus(
                artifact.name, path, artifact.sha256, digest, is_primary, True, load_warnings=other_warnings
            )
            logger.info("Model %s loaded and verified (sha256 %s)", artifact.name, digest)
        return registry

    @property
    def is_ready(self) -> bool:
        return len(self._models) == len(self.config.artifacts) and all(s.loaded for s in self.statuses.values())

    def require_ready(self) -> None:
        if not self.is_ready:
            failed = {n: s.error for n, s in self.statuses.items() if not s.loaded}
            raise ModelsNotReadyError(f"model inference is disabled; failed artifacts: {failed}")

    def names(self) -> list[str]:
        return [a.name for a in self.config.artifacts]

    def get(self, name: str) -> LoadedModel:
        self.require_ready()
        return self._models[name]

    @property
    def primary(self) -> LoadedModel:
        return self.get(self.config.primary)

    def models(self) -> list[LoadedModel]:
        self.require_ready()
        return [self._models[name] for name in self.names()]


def _hash_file_quietly(path: Path) -> str | None:
    try:
        with open(path, "rb") as handle:
            return sha256_bytes(handle.read())
    except OSError:
        return None
