"""Real artifact loading and verification (Requirements 1.1-1.5). Uses the three actual models."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import warnings

import pytest

from socmation.ml.registry import ModelRegistry
from tests.conftest import CONFIG_PATH, MODELS_DIR, PROJECT_ROOT

pytestmark = pytest.mark.real_models

PINNED = {
    "logistic_regression_final.joblib": "722d58bf62017144d053de819384c0540c573a57b83177a926f76adb296aaa64",
    "decision_tree_final.joblib": "4b70cda570f5f93a752a240ad424dc0c5e2a8acf135b5634b5eeda8c4747b9c8",
    "random_forest_final.joblib": "ece981957978e9bbd53ac7027a26f7aa1532423ff220fe967b93e43400fa0433",
}
EXPECTED_CLASSIFIERS = {
    "logistic_regression": "LogisticRegression",
    "decision_tree": "DecisionTreeClassifier",
    "random_forest": "RandomForestClassifier",
}


def _snapshot() -> dict:
    snapshot = {}
    for path in sorted(MODELS_DIR.iterdir()):
        stat = path.stat()
        snapshot[path.name] = (stat.st_size, stat.st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
    return snapshot


def test_models_directory_contains_exactly_the_pinned_files():
    snapshot = _snapshot()
    assert sorted(snapshot) == sorted(PINNED)
    assert {name: digest for name, (_, _, digest) in snapshot.items()} == PINNED


def test_all_three_real_models_load_and_pass_contract(real_registry):
    assert real_registry.is_ready
    assert real_registry.names() == ["logistic_regression", "decision_tree", "random_forest"]
    assert real_registry.primary.name == "logistic_regression"
    for model in real_registry.models():
        status = real_registry.statuses[model.name]
        assert status.hash_matches
        assert PINNED[model.path.name] == model.sha256
        assert model.feature_names == ["rule_level", "rule_id", "rule_groups", "decoder", "event_name", "protocol"]
        assert model.classes == [0, 1]
        assert type(model.pipeline.named_steps["classifier"]).__name__ == EXPECTED_CLASSIFIERS[model.name]
        assert status.load_warnings == ()


def test_real_models_load_without_any_warnings(real_settings):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ModelRegistry.load(real_settings.models).require_ready()
    assert [str(w.message) for w in caught] == []


def test_loading_never_modifies_model_files(real_settings):
    before = _snapshot()
    ModelRegistry.load(real_settings.models).require_ready()
    ModelRegistry.load(real_settings.models).require_ready()
    assert _snapshot() == before


def test_verify_cli_passes():
    completed = subprocess.run(
        [sys.executable, "-m", "socmation.ml.verify", "--config", str(CONFIG_PATH)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "RESULT: PASS" in completed.stdout
    assert completed.stdout.count("hash      MATCH") == 3
