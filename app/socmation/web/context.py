"""Per-run application context for the Analyst UI (M7).

Settings are re-read from the configuration file on **every** script run, so
connector profiles and other edits appear without restarting the web service
(the M6 status page cached them forever). Only the ``Database`` (a connection
pool, keyed by path) and the log-redaction registry are cached. The signed-in
principal lives in ``st.session_state`` only (server side).

The configuration path comes from ``SOCMATION_CONFIG``, then ``--config`` after
``--`` on the ``streamlit run`` command line, then the project default.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import streamlit as st

from socmation.auth.principal import Principal
from socmation.config.loader import ConfigError, load_settings
from socmation.config.logging_setup import configure_logging, redact_logger_family
from socmation.config.secrets import RedactionRegistry, default_resolver
from socmation.config.settings import Settings
from socmation.persistence.database import Database
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.persistence.types import utc_now

PRINCIPAL_KEY = "principal"


# ----------------------------------------------------------------------------- log redaction in the web process
# The worker and the CLIs install the redacting log handler at start-up; the web process does it here, once per
# script run (cheap and idempotent). Every secret a configured connector profile references is resolved into one
# process-wide registry, so a web log line that contains it (from SOCmation code, or an exception that Streamlit
# logs) shows the redaction marker instead. The values are only held in memory, as the resolvers already do.


@st.cache_resource(show_spinner=False)
def web_redaction_registry() -> RedactionRegistry:
    return RedactionRegistry()


def configure_web_logging(settings: Settings) -> RedactionRegistry:
    registry = web_redaction_registry()
    resolver = default_resolver(registry)
    for profile in settings.connectors:
        for endpoint in (profile.indexer, profile.manager_api):
            if endpoint is not None and endpoint.password_secret:
                resolver.resolve(endpoint.password_secret)
    configure_logging(settings, registry)
    redact_logger_family("streamlit", registry)
    return registry


def config_path(argv: list[str] | None = None) -> Path:
    if os.environ.get("SOCMATION_CONFIG"):
        return Path(os.environ["SOCMATION_CONFIG"])
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args, _ = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
    return args.config


@st.cache_resource(show_spinner=False)
def _database(path: str, busy_timeout_ms: int) -> Database:
    return Database(path, busy_timeout_ms=busy_timeout_ms)


@dataclass
class Context:
    settings: Settings
    database: Database
    config_path: Path
    loaded_at: datetime
    principal: Principal | None
    clock: Callable[[], datetime] = utc_now
    pages: dict = field(default_factory=dict)

    def now(self) -> datetime:
        return self.clock()

    def require_principal(self) -> Principal:
        if self.principal is None:
            raise PermissionError("not signed in")
        return self.principal


def load_context() -> Context:
    """Load settings now (never cached); stop the run with an error if the configuration is invalid."""
    path = config_path()
    try:
        settings = load_settings(path)
    except ConfigError as exc:
        st.error(f"The configuration file {path} is invalid. Fix it and reload this page.")
        st.code("\n".join(exc.problems), language=None)
        st.stop()
    database = _database(str(settings.database.path), settings.database.busy_timeout_ms)
    return Context(settings, database, path, utc_now(), st.session_state.get(PRINCIPAL_KEY))
