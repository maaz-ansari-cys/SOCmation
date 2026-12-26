"""Secret providers and log redaction (Requirements 22.2, 22.3)."""

from __future__ import annotations

import logging
import sys

import pytest
from pydantic import SecretStr

from socmation.config.loader import load_settings
from socmation.config.logging_setup import REDACTION_MARKER, RedactingFormatter, configure_logging, redact
from socmation.config.secrets import (
    EnvSecretProvider,
    MissingSecretError,
    RedactionRegistry,
    SecretProvider,
    SecretResolver,
    default_resolver,
)
from tests.conftest import CONFIG_PATH


class DictProvider:
    def __init__(self, values: dict[str, str]) -> None:
        self.values = values
        self.calls: list[str] = []

    def get(self, name: str) -> SecretStr | None:
        self.calls.append(name)
        value = self.values.get(name)
        return None if value is None else SecretStr(value)


def _record(msg, args=None, exc_info=None) -> logging.LogRecord:
    return logging.LogRecord("socmation.test", logging.ERROR, __file__, 1, msg, args, exc_info)


def test_env_provider_reads_prefixed_variable():
    provider = EnvSecretProvider(environ={"SOCMATION_WAZUH_PASSWORD": "pw-123"})
    value = provider.get("wazuh_password")
    assert isinstance(value, SecretStr)
    assert value.get_secret_value() == "pw-123"
    assert provider.variable_name("wazuh_password") == "SOCMATION_WAZUH_PASSWORD"


def test_env_provider_returns_none_for_missing_or_empty():
    provider = EnvSecretProvider(environ={"SOCMATION_EMPTY": ""})
    assert provider.get("missing") is None
    assert provider.get("empty") is None


def test_env_provider_uses_process_environment(monkeypatch):
    monkeypatch.setenv("SOCMATION_DEMO_SECRET", "from-env")
    assert EnvSecretProvider().get("demo_secret").get_secret_value() == "from-env"


def test_env_provider_satisfies_protocol():
    assert isinstance(EnvSecretProvider(environ={}), SecretProvider)


def test_resolver_tries_providers_in_order():
    first = DictProvider({"token": "first-value"})
    second = DictProvider({"token": "second-value", "other": "second-only"})
    resolver = SecretResolver([first, second], RedactionRegistry())
    assert resolver.require("token").get_secret_value() == "first-value"
    assert second.calls == []
    assert resolver.require("other").get_secret_value() == "second-only"
    assert first.calls == ["token", "other"]


def test_missing_secret_error_names_reference_only():
    resolver = SecretResolver([DictProvider({"present": "s3cr3t-value"})], RedactionRegistry())
    assert resolver.resolve("absent") is None
    with pytest.raises(MissingSecretError) as info:
        resolver.require("absent")
    assert "absent" in str(info.value)
    assert "s3cr3t-value" not in str(info.value)


def test_secretstr_repr_is_masked():
    value = SecretStr("hunter2-password")
    assert "hunter2-password" not in repr(value)
    assert "hunter2-password" not in str(value)


def test_resolved_values_are_registered_for_redaction():
    registry = RedactionRegistry()
    resolver = SecretResolver([DictProvider({"a": "alpha-secret", "b": ""})], registry)
    resolver.resolve("a")
    resolver.resolve("b")
    assert registry.values_longest_first() == ["alpha-secret"]


def test_default_resolver_uses_environment(monkeypatch):
    monkeypatch.setenv("SOCMATION_INDEXER_PASSWORD", "env-pw")
    registry = RedactionRegistry()
    assert default_resolver(registry).require("indexer_password").get_secret_value() == "env-pw"
    assert "env-pw" in registry.values_longest_first()


def test_registry_ignores_empty_values():
    registry = RedactionRegistry()
    registry.register("")
    registry.register(SecretStr(""))
    assert len(registry) == 0


def test_formatter_redacts_message_args_and_traceback():
    registry = RedactionRegistry()
    registry.register("p@ss-WORD-42")
    formatter = RedactingFormatter(registry)
    assert "p@ss-WORD-42" not in formatter.format(_record("login with p@ss-WORD-42 failed"))
    assert "p@ss-WORD-42" not in formatter.format(_record("login with %s failed", ("p@ss-WORD-42",)))
    try:
        raise RuntimeError("connection refused for p@ss-WORD-42")
    except RuntimeError:
        output = formatter.format(_record("error", exc_info=sys.exc_info()))
    assert "p@ss-WORD-42" not in output
    assert REDACTION_MARKER in output


def test_longer_secret_wins_over_its_prefix():
    registry = RedactionRegistry()
    registry.register("abc")
    registry.register("abcdef")
    assert redact("x abcdef y abc z", registry) == f"x {REDACTION_MARKER} y {REDACTION_MARKER} z"


def test_secret_containing_marker_characters_is_redacted():
    registry = RedactionRegistry()
    registry.register("*R*")
    output = redact("before *R* after", registry)
    assert output == f"before {REDACTION_MARKER} after"


def test_configure_logging_installs_redacting_handler(monkeypatch, capsys):
    monkeypatch.setenv("SOCMATION_DEMO_SECRET", "demo-secret-value-9")
    registry = RedactionRegistry()
    secret = default_resolver(registry).require("demo_secret")
    handler = configure_logging(load_settings(CONFIG_PATH), registry)
    try:
        logging.getLogger("socmation.demo").warning("connecting with %s", secret.get_secret_value())
        err = capsys.readouterr().err
    finally:
        logging.getLogger().removeHandler(handler)
    assert "demo-secret-value-9" not in err
    assert REDACTION_MARKER in err
