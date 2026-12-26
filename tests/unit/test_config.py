"""Configuration schema and loader (Requirement 22.1)."""

from __future__ import annotations

import copy

import pytest
import yaml

from socmation.config.loader import ConfigError, load_settings, parse_settings
from tests.conftest import CONFIG_PATH, MODELS_DIR

PINNED = {
    "logistic_regression": "722d58bf62017144d053de819384c0540c573a57b83177a926f76adb296aaa64",
    "decision_tree": "4b70cda570f5f93a752a240ad424dc0c5e2a8acf135b5634b5eeda8c4747b9c8",
    "random_forest": "ece981957978e9bbd53ac7027a26f7aa1532423ff220fe967b93e43400fa0433",
}


@pytest.fixture()
def raw_config() -> dict:
    return yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))


def test_shipped_config_loads_with_pinned_hashes():
    settings = load_settings(CONFIG_PATH)
    assert settings.models.primary == "logistic_regression"
    assert settings.models.expected_sklearn_version == "1.6.1"
    assert settings.models.expected_features == [
        "rule_level", "rule_id", "rule_groups", "decoder", "event_name", "protocol",
    ]
    assert {a.name: a.sha256 for a in settings.models.artifacts} == PINNED
    assert settings.models.directory == MODELS_DIR.resolve()
    assert settings.logging.level == "INFO"


def test_unknown_key_is_rejected(raw_config):
    raw_config["models"]["unexpected"] = 1
    with pytest.raises(ConfigError) as info:
        parse_settings(raw_config)
    assert any("unexpected" in p for p in info.value.problems)


def test_unknown_top_level_key_is_rejected(raw_config):
    raw_config["wazuh_password"] = "should-not-be-here"
    with pytest.raises(ConfigError):
        parse_settings(raw_config)


@pytest.mark.parametrize("bad_hash", ["abc", PINNED["decision_tree"].upper(), PINNED["decision_tree"] + "0", "g" * 64])
def test_malformed_sha256_is_rejected(raw_config, bad_hash):
    raw_config["models"]["artifacts"][1]["sha256"] = bad_hash
    with pytest.raises(ConfigError) as info:
        parse_settings(raw_config)
    assert any("sha256" in p for p in info.value.problems)


def test_primary_must_be_an_artifact(raw_config):
    raw_config["models"]["primary"] = "gradient_boosting"
    with pytest.raises(ConfigError) as info:
        parse_settings(raw_config)
    assert any("gradient_boosting" in p for p in info.value.problems)


def test_duplicate_artifact_names_are_rejected(raw_config):
    raw_config["models"]["artifacts"][2]["name"] = "decision_tree"
    with pytest.raises(ConfigError) as info:
        parse_settings(raw_config)
    assert any("duplicate" in p for p in info.value.problems)


def test_filename_with_directory_is_rejected(raw_config):
    raw_config["models"]["artifacts"][0]["filename"] = "../elsewhere/model.joblib"
    with pytest.raises(ConfigError):
        parse_settings(raw_config)


def test_error_lists_every_problem(raw_config):
    broken = copy.deepcopy(raw_config)
    broken["models"]["artifacts"][0]["sha256"] = "short"
    broken["models"]["artifacts"][1]["sha256"] = "also-short"
    broken["logging"]["level"] = "LOUD"
    with pytest.raises(ConfigError) as info:
        parse_settings(broken)
    problems = info.value.problems
    assert len(problems) >= 3
    message = str(info.value)
    assert "artifacts.0.sha256" in message
    assert "artifacts.1.sha256" in message
    assert "logging.level" in message


def test_non_mapping_config_is_rejected():
    with pytest.raises(ConfigError):
        parse_settings(["not", "a", "mapping"])


def test_missing_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError) as info:
        load_settings(tmp_path / "config" / "absent.yaml")
    assert "cannot read file" in str(info.value)


def test_invalid_yaml_raises_config_error(tmp_path):
    path = tmp_path / "config" / "bad.yaml"
    path.parent.mkdir()
    path.write_text("models: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError) as info:
        load_settings(path)
    assert "invalid YAML" in str(info.value)


def test_relative_models_directory_resolves_against_project_root(tmp_path, raw_config):
    path = tmp_path / "config" / "socmation.yaml"
    path.parent.mkdir()
    path.write_text(yaml.safe_dump(raw_config), encoding="utf-8")
    settings = load_settings(path)
    assert settings.models.directory == (tmp_path / "models").resolve()
