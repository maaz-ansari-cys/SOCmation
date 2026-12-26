"""Secret resolution (Requirements 22.2, 22.3).

M0 supports environment variables only. Providers form an ordered chain, so a
Windows Credential Manager provider can be added in M6 by appending another
``SecretProvider`` to the resolver without changing callers.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Mapping, Sequence
from typing import Protocol, runtime_checkable

from pydantic import SecretStr


class MissingSecretError(LookupError):
    """Raised when a required secret reference cannot be resolved. Never contains the value."""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"secret '{name}' is not configured in any secret provider")


@runtime_checkable
class SecretProvider(Protocol):
    def get(self, name: str) -> SecretStr | None:
        """Return the secret for ``name``, or None when this provider does not have it."""
        ...


class EnvSecretProvider:
    """Reads ``<prefix><NAME>`` from the process environment."""

    def __init__(self, prefix: str = "SOCMATION_", environ: Mapping[str, str] | None = None) -> None:
        self._prefix = prefix
        self._environ = environ if environ is not None else os.environ

    def variable_name(self, name: str) -> str:
        return f"{self._prefix}{name.upper()}"

    def get(self, name: str) -> SecretStr | None:
        value = self._environ.get(self.variable_name(name))
        if value is None or value == "":
            return None
        return SecretStr(value)


class RedactionRegistry:
    """Thread-safe set of secret values that must never appear in log output."""

    def __init__(self) -> None:
        self._values: set[str] = set()
        self._lock = threading.Lock()

    def register(self, value: str | SecretStr) -> None:
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if raw:
            with self._lock:
                self._values.add(raw)

    def values_longest_first(self) -> list[str]:
        with self._lock:
            return sorted(self._values, key=len, reverse=True)

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)


class SecretResolver:
    """Tries providers in order and registers every resolved value for redaction."""

    def __init__(self, providers: Sequence[SecretProvider], registry: RedactionRegistry) -> None:
        self._providers = list(providers)
        self._registry = registry

    def resolve(self, name: str) -> SecretStr | None:
        for provider in self._providers:
            value = provider.get(name)
            if value is not None and value.get_secret_value() != "":
                self._registry.register(value)
                return value
        return None

    def require(self, name: str) -> SecretStr:
        value = self.resolve(name)
        if value is None:
            raise MissingSecretError(name)
        return value


def default_resolver(registry: RedactionRegistry) -> SecretResolver:
    """Resolver used by the application in M0: environment variables only."""
    return SecretResolver([EnvSecretProvider()], registry)
