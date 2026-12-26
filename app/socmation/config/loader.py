"""YAML configuration loading with schema validation (Requirement 22.1)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from socmation.config.settings import Settings


class ConfigError(Exception):
    """Raised when configuration cannot be read or fails validation.

    ``problems`` lists every individual problem found.
    """

    def __init__(self, source: str, problems: list[str]) -> None:
        self.source = source
        self.problems = list(problems)
        lines = "\n".join(f"  - {p}" for p in self.problems)
        super().__init__(f"Invalid configuration in {source}:\n{lines}")


def _format_validation_error(error: ValidationError) -> list[str]:
    problems = []
    for item in error.errors():
        location = ".".join(str(part) for part in item["loc"]) or "<root>"
        problems.append(f"{location}: {item['msg']}")
    return problems


def project_root_for(config_path: Path) -> Path:
    """Project root is the parent of the directory that contains the config file."""
    return config_path.resolve().parent.parent


def parse_settings(data: Any, *, source: str = "<data>", root: Path | None = None) -> Settings:
    """Validate already-parsed configuration data.

    A relative ``models.directory`` is resolved against ``root`` when given.
    """
    if not isinstance(data, dict):
        raise ConfigError(source, ["<root>: configuration must be a mapping"])
    try:
        settings = Settings.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(source, _format_validation_error(exc)) from None
    if root is not None and not settings.models.directory.is_absolute():
        models = settings.models.model_copy(update={"directory": (root / settings.models.directory).resolve()})
        settings = settings.model_copy(update={"models": models})
    if root is not None and not settings.database.path.is_absolute():
        database = settings.database.model_copy(update={"path": (root / settings.database.path).resolve()})
        settings = settings.model_copy(update={"database": database})
    inventory = settings.enrichment.asset_inventory_path
    if root is not None and inventory is not None and not inventory.is_absolute():
        enrichment = settings.enrichment.model_copy(update={"asset_inventory_path": (root / inventory).resolve()})
        settings = settings.model_copy(update={"enrichment": enrichment})
    if root is not None and settings.connectors:
        settings = settings.model_copy(update={"connectors": [_resolve_ca_files(p, root) for p in settings.connectors]})
    return settings


def _resolve_ca_files(profile, root: Path):
    updates = {}
    for name in ("indexer", "manager_api"):
        endpoint = getattr(profile, name)
        ca_file = endpoint.tls.ca_file if endpoint is not None else None
        if ca_file is not None and not ca_file.is_absolute():
            tls = endpoint.tls.model_copy(update={"ca_file": (root / ca_file).resolve()})
            updates[name] = endpoint.model_copy(update={"tls": tls})
    return profile.model_copy(update=updates) if updates else profile


def load_settings(path: str | Path) -> Settings:
    """Read, validate and return settings from a YAML file."""
    config_path = Path(path)
    source = str(config_path)
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(source, [f"cannot read file: {exc.strerror or exc}"]) from None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(source, [f"invalid YAML: {exc}"]) from None
    return parse_settings(data, source=source, root=project_root_for(config_path))
