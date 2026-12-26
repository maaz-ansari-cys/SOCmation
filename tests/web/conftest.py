from __future__ import annotations

import pytest
import streamlit as st

from tests.dbsupport import make_database
from tests.m4support import users
from tests.m7support import write_config


@pytest.fixture()
def world(tmp_path, monkeypatch):
    """Migrated database with admin, lead, alice (l1) and bob (l1), and SOCMATION_CONFIG pointing at it."""
    database = make_database(tmp_path / "m7.db")
    people = users(database)
    config = write_config(tmp_path, database.path)
    monkeypatch.setenv("SOCMATION_CONFIG", str(config))
    yield {"db": database, "people": people, "config": config, "tmp": tmp_path}
    st.cache_resource.clear()
    database.dispose()
