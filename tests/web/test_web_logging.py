"""Secret redaction in the web process: SOCmation loggers and Streamlit's own (non-propagating) loggers."""

from __future__ import annotations

import logging

import pytest
import streamlit as st

from socmation.config.loader import load_settings
from socmation.config.logging_setup import REDACTION_MARKER, RedactingFilter
from socmation.web.context import configure_web_logging
from tests.m7support import write_config

SECRET = "Web-Proc3ss-Secret-Value!"
API_SECRET = "Api-Secret-For-Web-77"


@pytest.fixture()
def web_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", SECRET)
    monkeypatch.setenv("SOCMATION_WAZUH_API_PASSWORD", API_SECRET)
    profile = {"id": "lab", "name": "Lab", "indexer": {
        "url": "https://wazuh-indexer.example:9200", "username": "reader", "password_secret": "WAZUH_INDEXER_PASSWORD"},
        "manager_api": {"url": "https://wazuh-manager.example:55000", "username": "api",
                        "password_secret": "WAZUH_API_PASSWORD"}}
    settings = load_settings(write_config(tmp_path, tmp_path / "web.db", connectors=[profile]))
    st.cache_resource.clear()
    yield settings
    st.cache_resource.clear()
    root = logging.getLogger()
    for handler in [h for h in root.handlers if getattr(h, "_socmation_handler", False)]:
        root.removeHandler(handler)
    for name in ["streamlit"] + [n for n in logging.root.manager.loggerDict if n.startswith("streamlit.")]:
        logger = logging.getLogger(name)
        for f in [f for f in logger.filters if isinstance(f, RedactingFilter)]:
            logger.removeFilter(f)


def test_configured_secrets_are_redacted_in_socmation_web_logs(web_settings, capsys):
    registry = configure_web_logging(web_settings)
    assert len(registry) == 2  # both referenced secrets, resolved without logging them
    log = logging.getLogger("socmation.web.sync_check")
    log.warning("check failed for %s with %s", "lab", SECRET)
    try:
        raise RuntimeError(f"connect failed: password={API_SECRET}")
    except RuntimeError:
        log.exception("internal error")
    err = capsys.readouterr().err
    assert SECRET not in err and API_SECRET not in err
    # one marker in the warning, one in the traceback's exception line
    assert err.count(REDACTION_MARKER) == 2 and "check failed for lab" in err and "RuntimeError: connect failed" in err


def test_streamlit_loggers_are_redacted_too(web_settings, capsys):
    from streamlit.logger import get_logger

    configure_web_logging(web_settings)
    uncaught = get_logger("streamlit.error_util")  # where Streamlit logs uncaught script exceptions
    configure_web_logging(web_settings)  # loggers created after the first call are covered by the next run
    configure_web_logging(web_settings)  # idempotent: still exactly one filter
    assert sum(isinstance(f, RedactingFilter) for f in uncaught.filters) == 1

    # Streamlit's console handler writes to the stream it captured at import time, so inspect what any handler of
    # this logger receives: logger filters run before every handler, including Streamlit's own.
    class Keep(logging.Handler):
        lines: list[str] = []

        def emit(self, record):
            Keep.lines.append(logging.Formatter("%(message)s").format(record))

    keep = Keep()
    uncaught.addHandler(keep)
    try:
        try:
            raise ValueError(f"bad response containing {SECRET}")
        except ValueError as exc:
            uncaught.error("Uncaught app execution for %s", SECRET, exc_info=exc)
    finally:
        uncaught.removeHandler(keep)
    text = "\n".join(Keep.lines)
    assert SECRET not in text and text.count(REDACTION_MARKER) == 2 and "ValueError: bad response containing" in text


def test_without_configured_secrets_messages_are_unchanged(tmp_path, capsys):
    settings = load_settings(write_config(tmp_path, tmp_path / "web.db"))
    st.cache_resource.clear()
    try:
        registry = configure_web_logging(settings)
        assert len(registry) == 0
        logging.getLogger("socmation.web").warning("plain message %d", 7)
        assert "plain message 7" in capsys.readouterr().err
    finally:
        st.cache_resource.clear()
        root = logging.getLogger()
        for handler in [h for h in root.handlers if getattr(h, "_socmation_handler", False)]:
            root.removeHandler(handler)
