"""Model Registry integrity checks (Requirements 1.1, 1.2, 1.4, 1.5).

These isolated unit tests use synthetic artifacts created in ``tmp_path`` only.
They never read or write the project's ``models/`` directory.
"""

from __future__ import annotations

import hashlib

import joblib
import numpy as np
import pandas as pd
import pytest
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder

from socmation.config.settings import ModelArtifactConfig, ModelsConfig
from socmation.ml import registry as registry_module
from socmation.ml.features import FEATURE_ORDER
from socmation.ml.registry import (
    FeatureContractError,
    ModelIntegrityError,
    ModelRegistry,
    ModelsNotReadyError,
    RuntimeVersionError,
)


def _sha(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fit_pipeline(columns, step_names=("preprocessor", "classifier"), labels=(0, 1)) -> Pipeline:
    frame = pd.DataFrame({c: ["a", "b", "a", "b"] for c in columns})
    target = np.array([labels[0], labels[1], labels[0], labels[1]])
    pipeline = Pipeline(
        [
            (step_names[0], ColumnTransformer([("enc", OrdinalEncoder(), list(columns))])),
            (step_names[1], LogisticRegression()),
        ]
    )
    return pipeline.fit(frame, target)


def _config(tmp_path, artifacts, primary=None) -> ModelsConfig:
    return ModelsConfig(
        directory=tmp_path,
        primary=primary or artifacts[0].name,
        expected_sklearn_version=sklearn.__version__,
        expected_features=list(FEATURE_ORDER),
        artifacts=artifacts,
    )


def _dump(tmp_path, name, obj) -> ModelArtifactConfig:
    path = tmp_path / f"{name}.joblib"
    joblib.dump(obj, path)
    return ModelArtifactConfig(name=name, filename=path.name, sha256=_sha(path))


def test_valid_synthetic_pipeline_loads(tmp_path):
    artifact = _dump(tmp_path, "good", _fit_pipeline(FEATURE_ORDER))
    registry = ModelRegistry.load(_config(tmp_path, [artifact]))
    assert registry.is_ready
    assert registry.primary.name == "good"
    assert registry.statuses["good"].hash_matches


def test_hash_mismatch_is_refused_without_unpickling(tmp_path, monkeypatch):
    path = tmp_path / "random.joblib"
    path.write_bytes(np.random.default_rng(0).bytes(256))
    artifact = ModelArtifactConfig(name="random", filename=path.name, sha256="0" * 64)
    calls = []
    monkeypatch.setattr(registry_module.joblib, "load", lambda *a, **k: calls.append(a))

    registry = ModelRegistry.load(_config(tmp_path, [artifact]))

    assert calls == []
    status = registry.statuses["random"]
    assert not status.loaded
    assert status.error_type == "ModelIntegrityError"
    assert status.actual_sha256 == _sha(path)
    assert not registry.is_ready
    with pytest.raises(ModelsNotReadyError):
        registry.require_ready()


def test_load_artifact_raises_integrity_error_directly(tmp_path):
    path = tmp_path / "x.joblib"
    path.write_bytes(b"not a pickle")
    artifact = ModelArtifactConfig(name="x", filename=path.name, sha256="f" * 64)
    with pytest.raises(ModelIntegrityError):
        registry_module.load_artifact(artifact, tmp_path, list(FEATURE_ORDER))


def test_missing_file_is_an_integrity_failure(tmp_path):
    artifact = ModelArtifactConfig(name="absent", filename="absent.joblib", sha256="a" * 64)
    registry = ModelRegistry.load(_config(tmp_path, [artifact]))
    assert registry.statuses["absent"].error_type == "ModelIntegrityError"
    assert registry.statuses["absent"].actual_sha256 is None


def test_version_mismatch_is_refused_before_any_load(tmp_path, monkeypatch):
    artifact = _dump(tmp_path, "good", _fit_pipeline(FEATURE_ORDER))
    config = _config(tmp_path, [artifact])
    calls = []
    monkeypatch.setattr(registry_module.joblib, "load", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(sklearn, "__version__", "9.9.9")
    with pytest.raises(RuntimeVersionError) as info:
        ModelRegistry.load(config)
    assert "9.9.9" in str(info.value)
    assert calls == []


def test_wrong_feature_names_are_refused(tmp_path):
    artifact = _dump(tmp_path, "other_columns", _fit_pipeline(["a", "b"]))
    registry = ModelRegistry.load(_config(tmp_path, [artifact]))
    status = registry.statuses["other_columns"]
    assert not status.loaded
    assert status.error_type == "FeatureContractError"
    assert status.hash_matches


def test_wrong_feature_order_is_refused(tmp_path):
    artifact = _dump(tmp_path, "reversed", _fit_pipeline(list(reversed(FEATURE_ORDER))))
    registry = ModelRegistry.load(_config(tmp_path, [artifact]))
    assert registry.statuses["reversed"].error_type == "FeatureContractError"


def test_wrong_step_names_are_refused(tmp_path):
    artifact = _dump(tmp_path, "steps", _fit_pipeline(FEATURE_ORDER, step_names=("prep", "model")))
    registry = ModelRegistry.load(_config(tmp_path, [artifact]))
    assert registry.statuses["steps"].error_type == "FeatureContractError"


def test_wrong_classes_are_refused(tmp_path):
    artifact = _dump(tmp_path, "classes", _fit_pipeline(FEATURE_ORDER, labels=(1, 2)))
    registry = ModelRegistry.load(_config(tmp_path, [artifact]))
    assert registry.statuses["classes"].error_type == "FeatureContractError"


def test_non_pipeline_object_is_refused(tmp_path):
    artifact = _dump(tmp_path, "dict", {"not": "a pipeline"})
    registry = ModelRegistry.load(_config(tmp_path, [artifact]))
    assert registry.statuses["dict"].error_type == "FeatureContractError"


def test_registry_not_ready_when_any_artifact_fails(tmp_path):
    good = _dump(tmp_path, "good", _fit_pipeline(FEATURE_ORDER))
    bad = ModelArtifactConfig(name="bad", filename=good.filename, sha256="b" * 64)
    registry = ModelRegistry.load(_config(tmp_path, [good, bad]))
    assert registry.statuses["good"].loaded
    assert not registry.statuses["bad"].loaded
    assert not registry.is_ready
    with pytest.raises(ModelsNotReadyError):
        registry.get("good")


def test_configured_feature_order_must_match_adapter(tmp_path):
    artifact = _dump(tmp_path, "good", _fit_pipeline(FEATURE_ORDER))
    config = ModelsConfig(
        directory=tmp_path,
        primary="good",
        expected_sklearn_version=sklearn.__version__,
        expected_features=list(reversed(FEATURE_ORDER)),
        artifacts=[artifact],
    )
    with pytest.raises(FeatureContractError):
        ModelRegistry.load(config)


def test_registry_does_not_write_to_model_directory(tmp_path):
    artifact = _dump(tmp_path, "good", _fit_pipeline(FEATURE_ORDER))
    before = {p.name: (p.stat().st_size, p.stat().st_mtime_ns, _sha(p)) for p in tmp_path.iterdir()}
    ModelRegistry.load(_config(tmp_path, [artifact]))
    after = {p.name: (p.stat().st_size, p.stat().st_mtime_ns, _sha(p)) for p in tmp_path.iterdir()}
    assert before == after
