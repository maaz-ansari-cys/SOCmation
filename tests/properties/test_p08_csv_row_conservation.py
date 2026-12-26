"""Property 8: CSV row conservation.

For any CSV whose rows all contain the required columns, the number of records
submitted to the pipeline equals the number of input rows. Every row is
accounted for exactly once (accepted + replayed + rejected = read), and a
re-run of the same file accepts nothing new.

Validates: Requirements 4.1
"""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from socmation.ingestion.csv_ingest import CsvIngestionService
from socmation.persistence.repositories import AlertRepository
from tests.dbsupport import FEATURES, build_csv, make_database, write_text

_cell = st.text(alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"), max_size=12)
_row = st.lists(_cell, min_size=len(FEATURES), max_size=len(FEATURES))


@pytest.fixture(scope="module")
def module_db():
    directory = Path(tempfile.mkdtemp(prefix="socm_p08_"))
    database = make_database(directory / "p08.db")
    yield database, directory
    database.dispose()


@given(
    rows=st.lists(_row, min_size=1, max_size=25),
    batch_size=st.integers(min_value=1, max_value=7),
    terminator=st.sampled_from(["\n", "\r\n"]),
)
def test_p08_every_row_is_submitted_and_accounted_for(module_db, rows, batch_size, terminator):
    database, directory = module_db
    header = list(FEATURES) + ["example_id"]
    unique = uuid.uuid4().hex  # makes each generated file a distinct source
    text = build_csv(header, [r + [unique] for r in rows], terminator=terminator)
    path = write_text(directory / f"{unique}.csv", text)
    service = CsvIngestionService(database, batch_size=batch_size)

    first = service.ingest(path)
    assert first.status == "completed"
    assert first.rows_read == len(rows)
    assert first.rows_accepted == len(rows)
    assert first.rows_replayed == first.rows_rejected == 0
    with database.read() as session:
        stored = AlertRepository(session).list_by_source(first.source_index)
    assert [a.source_doc_id for a in stored] == [str(n) for n in range(1, len(rows) + 1)]

    second = service.ingest(path)
    assert (second.rows_read, second.rows_accepted, second.rows_replayed) == (len(rows), 0, len(rows))
    with database.read() as session:
        assert AlertRepository(session).count(first.source_index) == len(rows)
