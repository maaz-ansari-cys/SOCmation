"""Shared test configuration.

Real-model tests load the three artifacts in ``models/`` read-only. Observations
(scores that are recorded rather than asserted) are written to
``build/test-observations/m0_observations.json`` at the end of the session.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from hypothesis import HealthCheck, settings

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config" / "socmation.yaml"
MODELS_DIR = PROJECT_ROOT / "models"
OBSERVATIONS_PATH = PROJECT_ROOT / "build" / "test-observations" / "m0_observations.json"

settings.register_profile(
    "socmation",
    max_examples=200,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile("socmation")

_OBSERVATIONS: dict[str, Any] = {}


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (np.floating, float)):
        number = float(value)
        return None if math.isnan(number) else number
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.bool_):
        return bool(value)
    return value


@pytest.fixture(scope="session")
def record_observation():
    def record(key: str, value: Any) -> None:
        _OBSERVATIONS[key] = _jsonable(value)

    return record


def pytest_sessionfinish(session, exitstatus):
    if _OBSERVATIONS:
        OBSERVATIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
        OBSERVATIONS_PATH.write_text(json.dumps(_OBSERVATIONS, indent=2, sort_keys=True), encoding="utf-8")


@pytest.fixture(scope="session")
def real_settings():
    from socmation.config.loader import load_settings

    return load_settings(CONFIG_PATH)


@pytest.fixture(scope="session")
def real_registry(real_settings):
    from socmation.ml.registry import ModelRegistry

    registry = ModelRegistry.load(real_settings.models)
    registry.require_ready()
    return registry
