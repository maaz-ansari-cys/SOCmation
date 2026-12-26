"""Feature Adapter: converts a feature record into the exact model input contract.

Requirements 2.1, 2.2, 2.3, 2.6. The contract was verified against the three
trained pipelines during inspection:

* Columns, in order: ``rule_level, rule_id, rule_groups, decoder, event_name, protocol``.
* ``rule_level`` is numeric (median imputer + scaler in the pipeline).
* ``rule_id`` categories are Python integers. Wazuh sends ``rule.id`` as a string,
  so decimal-digit strings are converted. Malformed values are rejected, never
  turned into null.
* ``rule_groups`` categories are ``json.dumps(list)`` strings with default separators.
* Missing values must reach the pipeline as float ``NaN``. The pipelines'
  ``SimpleImputer`` only detects ``NaN``; a Python ``None`` in a text column would
  not be imputed. Every null form is therefore converted to ``np.nan``.

Dtypes of the produced frame:

* ``rule_level``: float64.
* ``rule_id``: int64 when no value is missing; otherwise object dtype holding
  Python ``int`` values and ``np.nan``. pandas nullable ``Int64`` is not used
  because its ``pd.NA`` is not proven compatible with the pipelines.
* ``rule_groups``, ``decoder``, ``event_name``, ``protocol``: object.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

FEATURE_ORDER: tuple[str, ...] = (
    "rule_level",
    "rule_id",
    "rule_groups",
    "decoder",
    "event_name",
    "protocol",
)
TEXT_FEATURES: tuple[str, ...] = ("decoder", "event_name", "protocol")

_INT64_MAX = int(np.iinfo(np.int64).max)
_DIGITS = re.compile(r"[0-9]+")
_REPR_LIMIT = 80


def _short_repr(value: Any) -> str:
    text = repr(value)
    return text if len(text) <= _REPR_LIMIT else text[: _REPR_LIMIT - 3] + "..."


class FeatureValidationError(ValueError):
    """A feature value violates the model input contract. The alert must not be scored."""

    def __init__(self, field_name: str, reason: str, value: Any) -> None:
        self.field = field_name
        self.reason = reason
        self.value_repr = _short_repr(value)
        super().__init__(f"{field_name}: {reason} (got {self.value_repr})")


def is_null(value: Any) -> bool:
    """True for None, float/NumPy NaN, pd.NA and pd.NaT."""
    if value is None or value is pd.NA or value is pd.NaT:
        return True
    if isinstance(value, (float, np.floating)) and math.isnan(value):
        return True
    return False


def adapt_rule_level(value: Any) -> float:
    if isinstance(value, (bool, np.bool_)):
        raise FeatureValidationError("rule_level", "booleans are not valid rule levels", value)
    if not isinstance(value, (int, float, np.integer, np.floating)):
        raise FeatureValidationError("rule_level", "must be a number", value)
    try:
        number = float(value)
    except OverflowError:
        raise FeatureValidationError("rule_level", "is outside the float range", value) from None
    if not math.isfinite(number):
        raise FeatureValidationError("rule_level", "must be a finite number", value)
    return number


def adapt_rule_id(value: Any) -> int:
    if isinstance(value, (bool, np.bool_)):
        raise FeatureValidationError("rule_id", "booleans are not valid rule identifiers", value)
    if isinstance(value, (int, np.integer)):
        number = int(value)
    elif isinstance(value, (float, np.floating)):
        as_float = float(value)
        if not math.isfinite(as_float):
            raise FeatureValidationError("rule_id", "must be a finite number", value)
        if not as_float.is_integer():
            raise FeatureValidationError("rule_id", "must be a whole number", value)
        number = int(as_float)
    elif isinstance(value, str):
        if not _DIGITS.fullmatch(value):
            raise FeatureValidationError(
                "rule_id", "string must contain only the decimal digits 0-9, with no sign, point or spaces", value
            )
        number = int(value)
    else:
        raise FeatureValidationError("rule_id", f"unsupported type {type(value).__name__}", value)
    if number < 0:
        raise FeatureValidationError("rule_id", "must be non-negative", value)
    if number > _INT64_MAX:
        raise FeatureValidationError("rule_id", "exceeds the int64 range", value)
    return number


def adapt_rule_groups(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        items = list(value)
    elif isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, RecursionError):
            raise FeatureValidationError("rule_groups", "string must be a JSON array of strings", value) from None
        if not isinstance(parsed, list):
            raise FeatureValidationError("rule_groups", "string must be a JSON array of strings", value)
        items = parsed
    else:
        raise FeatureValidationError(
            "rule_groups", f"must be a list of strings or JSON array text, not {type(value).__name__}", value
        )
    for item in items:
        if not isinstance(item, str):
            raise FeatureValidationError("rule_groups", "every group must be a string", value)
    return json.dumps([str(item) for item in items])


def _text_adapter(field_name: str) -> Callable[[Any], str]:
    def adapt(value: Any) -> str:
        if not isinstance(value, str):
            raise FeatureValidationError(field_name, f"must be a string, not {type(value).__name__}", value)
        return str(value)

    return adapt


_ADAPTERS: dict[str, Callable[[Any], Any]] = {
    "rule_level": adapt_rule_level,
    "rule_id": adapt_rule_id,
    "rule_groups": adapt_rule_groups,
    **{name: _text_adapter(name) for name in TEXT_FEATURES},
}


def adapt_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and convert one record. Missing keys and null values become ``np.nan``.

    Keys other than the six model features are ignored. Raises
    ``FeatureValidationError`` for the first invalid feature.
    """
    if not isinstance(record, Mapping):
        raise FeatureValidationError("<record>", "record must be a mapping", record)
    adapted: dict[str, Any] = {}
    for name in FEATURE_ORDER:
        value = record.get(name)
        adapted[name] = np.nan if is_null(value) else _ADAPTERS[name](value)
    return adapted


def _object_column(values: Sequence[Any]) -> np.ndarray:
    column = np.empty(len(values), dtype=object)
    for position, value in enumerate(values):
        column[position] = value
    return column


def to_frame(adapted: Sequence[Mapping[str, Any]], index: Sequence[int] | None = None) -> pd.DataFrame:
    """Build the model input frame from records already produced by ``adapt_record``."""
    rule_ids = [row["rule_id"] for row in adapted]
    if any(is_null(value) for value in rule_ids):
        rule_id_column = _object_column([np.nan if is_null(v) else int(v) for v in rule_ids])
    else:
        rule_id_column = np.array(rule_ids, dtype=np.int64)
    columns = {
        "rule_level": np.array([row["rule_level"] for row in adapted], dtype=np.float64),
        "rule_id": rule_id_column,
    }
    for name in ("rule_groups", *TEXT_FEATURES):
        columns[name] = _object_column([row[name] for row in adapted])
    frame = pd.DataFrame(columns, index=None if index is None else list(index))
    return frame[list(FEATURE_ORDER)]


@dataclass(frozen=True)
class Rejection:
    index: int
    field: str
    reason: str
    value_repr: str


@dataclass(frozen=True)
class AdaptationResult:
    """Model input for accepted records plus the reasons other records were rejected.

    ``frame`` is indexed by the position of each accepted record in the input.
    """

    frame: pd.DataFrame
    accepted_indices: list[int] = field(default_factory=list)
    rejections: list[Rejection] = field(default_factory=list)


def adapt_batch(records: Iterable[Mapping[str, Any]]) -> AdaptationResult:
    """Adapt many records. Invalid records are reported and excluded; valid ones are kept."""
    accepted: list[dict[str, Any]] = []
    accepted_indices: list[int] = []
    rejections: list[Rejection] = []
    for position, record in enumerate(records):
        try:
            accepted.append(adapt_record(record))
            accepted_indices.append(position)
        except FeatureValidationError as error:
            rejections.append(Rejection(position, error.field, error.reason, error.value_repr))
    return AdaptationResult(to_frame(accepted, index=accepted_indices), accepted_indices, rejections)


def adapt_to_frame(record: Mapping[str, Any]) -> pd.DataFrame:
    """Adapt a single record into a one-row model input frame."""
    return to_frame([adapt_record(record)])
