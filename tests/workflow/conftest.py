from __future__ import annotations

import pytest

from tests.dbsupport import make_database
from tests.m4support import users


@pytest.fixture()
def db(tmp_path):
    database = make_database(tmp_path / "m5.db")
    yield database
    database.dispose()


@pytest.fixture()
def people(db):
    return users(db)
