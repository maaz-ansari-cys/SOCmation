"""Enrichment from authorized local sources only (Requirements 9.1-9.4, task 16.1).

Sources:

* ``asset_inventory``: an optional, administrator-supplied CSV with columns
  ``match_field,match_value,owner,criticality``. ``match_field`` is ``agent_id``,
  ``agent_name`` or ``agent_ip``; matching is exact and tried in that order.
* ``internal_history``: SOCmation's own stored alerts (prior alert count and
  first-seen time for the alert's agent and source address).

No network or external threat-intelligence service is contacted. When a source
has no data for an alert, nothing is recorded; values are never inferred.
"""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass
from pathlib import Path

INVENTORY_COLUMNS = ("match_field", "match_value", "owner", "criticality")
INVENTORY_MATCH_FIELDS = ("agent_id", "agent_name", "agent_ip")
CRITICALITY_LEVELS = ("low", "medium", "high", "critical")
HISTORY_FIELDS = ("agent_id", "src_ip")

SOURCE_ASSET_INVENTORY = "asset_inventory"
SOURCE_INTERNAL_HISTORY = "internal_history"


class AssetInventoryError(ValueError):
    """The asset inventory file is unreadable or invalid; enrichment refuses to use it."""


@dataclass(frozen=True)
class AssetRecord:
    match_field: str
    match_value: str
    owner: str | None
    criticality: str | None


@dataclass(frozen=True)
class EnrichmentValue:
    source: str
    attribute: str
    value: str
    source_ref: str


class AssetInventory:
    def __init__(self, records: list[AssetRecord], sha256: str) -> None:
        self.sha256 = sha256
        self._index = {(r.match_field, r.match_value): r for r in records}

    @classmethod
    def load(cls, path: str | Path) -> "AssetInventory":
        path = Path(path)
        try:
            data = path.read_bytes()
            text = data.decode("utf-8-sig")
        except OSError as exc:
            raise AssetInventoryError(f"cannot read asset inventory {path}: {exc}") from None
        except UnicodeDecodeError:
            raise AssetInventoryError(f"asset inventory {path} is not UTF-8") from None
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if reader.fieldnames is None or tuple(reader.fieldnames) != INVENTORY_COLUMNS:
            raise AssetInventoryError(f"asset inventory header must be exactly {','.join(INVENTORY_COLUMNS)}")
        records, problems, seen = [], [], set()
        for line, row in enumerate(reader, start=2):
            if None in row or any(v is None for v in row.values()):
                problems.append(f"line {line}: wrong number of fields")
                continue
            field, value = row["match_field"], row["match_value"]
            criticality = row["criticality"] or None
            if field not in INVENTORY_MATCH_FIELDS:
                problems.append(f"line {line}: match_field must be one of {list(INVENTORY_MATCH_FIELDS)}")
            if not value:
                problems.append(f"line {line}: match_value is empty")
            if criticality is not None and criticality not in CRITICALITY_LEVELS:
                problems.append(f"line {line}: criticality must be one of {list(CRITICALITY_LEVELS)}")
            if (field, value) in seen:
                problems.append(f"line {line}: duplicate entry for {field}={value}")
            seen.add((field, value))
            records.append(AssetRecord(field, value, row["owner"] or None, criticality))
        if problems:
            raise AssetInventoryError("invalid asset inventory: " + "; ".join(problems))
        return cls(records, hashlib.sha256(data).hexdigest())

    def lookup(self, alert) -> list[EnrichmentValue]:
        for field in INVENTORY_MATCH_FIELDS:
            value = getattr(alert, field)
            if value is None:
                continue
            record = self._index.get((field, value))
            if record is None:
                continue
            ref = f"asset_inventory:{self.sha256}"
            values = [EnrichmentValue(SOURCE_ASSET_INVENTORY, "matched_on", f"{field}={value}", ref)]
            if record.owner is not None:
                values.append(EnrichmentValue(SOURCE_ASSET_INVENTORY, "owner", record.owner, ref))
            if record.criticality is not None:
                values.append(EnrichmentValue(SOURCE_ASSET_INVENTORY, "criticality", record.criticality, ref))
            return values
        return []
