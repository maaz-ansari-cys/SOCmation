"""Logging configuration with secret redaction (Requirement 22.3)."""

from __future__ import annotations

import logging
import re
import sys

from socmation.config.secrets import RedactionRegistry
from socmation.config.settings import Settings

REDACTION_MARKER = "***REDACTED***"
DEFAULT_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def redact(text: str, registry: RedactionRegistry) -> str:
    """Replace every registered secret in ``text`` with the redaction marker.

    A single left-to-right regex pass is used, preferring the longest secret at
    each position. Inserted markers are never re-scanned, so one secret cannot be
    matched across a marker produced for another.
    """
    secrets = registry.values_longest_first()
    if not secrets:
        return text
    pattern = re.compile("|".join(re.escape(secret) for secret in secrets))
    return pattern.sub(REDACTION_MARKER, text)


class RedactingFormatter(logging.Formatter):
    """Formats the full record (message, %-args, traceback, stack) and then redacts it."""

    def __init__(self, registry: RedactionRegistry, fmt: str = DEFAULT_FORMAT, datefmt: str | None = None) -> None:
        super().__init__(fmt=fmt, datefmt=datefmt)
        self._registry = registry

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record), self._registry)


class RedactingFilter(logging.Filter):
    """Redacts a record in place (message, traceback, stack) for loggers whose handlers keep their own formatter,
    such as Streamlit's console loggers, which do not propagate to the root handler."""

    def __init__(self, registry: RedactionRegistry) -> None:
        super().__init__()
        self._registry = registry

    def filter(self, record: logging.LogRecord) -> bool:
        if not len(self._registry):
            return True
        try:
            message = record.getMessage()
        except Exception:  # a malformed %-format: leave the record to the handler's own error path
            return True
        record.msg, record.args = redact(message, self._registry), None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = redact(record.exc_text, self._registry)
        if record.stack_info:
            record.stack_info = redact(record.stack_info, self._registry)
        return True


def redact_logger_family(prefix: str, registry: RedactionRegistry) -> int:
    """Attach one ``RedactingFilter`` to every existing logger named ``prefix`` or ``prefix.*``. Idempotent;
    returns how many loggers carry it. Loggers created later are covered by the next call."""
    names = [prefix] + [n for n in list(logging.root.manager.loggerDict) if n.startswith(prefix + ".")]
    count = 0
    for name in names:
        logger = logging.getLogger(name)
        existing = [f for f in logger.filters if isinstance(f, RedactingFilter)]
        if existing:
            existing[0]._registry = registry  # the registry may have been replaced (cache cleared)
        else:
            logger.addFilter(RedactingFilter(registry))
        count += 1
    return count


def configure_logging(settings: Settings, registry: RedactionRegistry) -> logging.Handler:
    """Install a single redacting stream handler on the root logger and return it."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, "_socmation_handler", False):
            root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(RedactingFormatter(registry))
    handler._socmation_handler = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    root.setLevel(settings.logging.level)
    return handler
