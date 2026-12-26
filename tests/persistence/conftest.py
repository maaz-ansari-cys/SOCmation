from __future__ import annotations

import pytest

from tests.dbsupport import make_database


@pytest.fixture()
def db(tmp_path):
    database = make_database(tmp_path / "test.db")
    yield database
    database.dispose()
