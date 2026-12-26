"""Correlation keys (Requirements 8.1-8.3, task 15.1).

Key strategies come from configuration and are tried in order; the first whose
fields are all present on the alert forms its key, e.g. ``agent_id=001|src_ip=10.0.0.5``.
An alert with no complete strategy has no key and is placed in a group of its
own, so alerts without identifying fields are never grouped together by accident.

Grouping is a pure function of (key, epoch-aligned correlation window), so it
does not depend on processing order. Only operational fields are allowed in
keys (validated in configuration); dataset labels can never be used.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from socmation.config.settings import CorrelationConfig


@dataclass(frozen=True)
class CorrelationKey:
    key: str | None
    strategy: tuple[str, ...] | None
    reason: str


def _value(alert: Any, name: str) -> Any:
    return alert.get(name) if isinstance(alert, dict) else getattr(alert, name)


def correlation_key(alert: Any, strategies: Sequence[Sequence[str]]) -> CorrelationKey:
    for strategy in strategies:
        values = [(_value(alert, name)) for name in strategy]
        if all(v is not None and v != "" for v in values):
            key = "|".join(f"{name}={json.dumps(value, ensure_ascii=False)}" for name, value in zip(strategy, values))
            return CorrelationKey(key, tuple(strategy), f"strategy {list(strategy)}")
    return CorrelationKey(None, None, "no key strategy has all its fields present; alert kept in its own group")


def correlation_config_version(config: CorrelationConfig) -> str:
    """Content hash of the windowing and key settings that define duplicates and groups."""
    payload = {
        "duplicate_window_seconds": config.duplicate_window_seconds,
        "correlation_window_seconds": config.correlation_window_seconds,
        "key_strategies": config.key_strategies,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
