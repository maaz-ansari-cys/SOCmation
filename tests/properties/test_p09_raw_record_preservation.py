"""Property 9: Raw record preservation.

For any ingested source record, the stored raw record is identical to the input
and the retained source identifiers and event timestamp equal those of the
input. Checked through the database for both CSV rows and Wazuh JSON documents.

Validates: Requirements 4.3, 6.2, 6.3
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from socmation.ingestion.csv_ingest import CsvIngestionService
from socmation.ingestion.normalizer import normalize_wazuh
from socmation.ingestion.records import RAW_FORMAT_JSON, NormalizedRecord, RawRecord
from socmation.persistence.repositories import AlertRepository
from tests.dbsupport import FEATURES, make_database, write_text

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)
_TEXT = st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00")
_cell = st.text(alphabet=_TEXT, max_size=16)


@pytest.fixture(scope="module")
def module_db():
    directory = Path(tempfile.mkdtemp(prefix="socm_p09_"))
    database = make_database(directory / "p09.db")
    yield database, directory
    database.dispose()


@given(
    rows=st.lists(st.lists(_cell, min_size=7, max_size=7), min_size=1, max_size=8),
    terminator=st.sampled_from(["\n", "\r\n"]),
    quoting=st.sampled_from([csv.QUOTE_MINIMAL, csv.QUOTE_ALL]),
)
def test_p09_csv_raw_rows_are_stored_exactly(module_db, rows, terminator, quoting):
    database, directory = module_db
    header = list(FEATURES) + ["notes"]
    unique = uuid.uuid4().hex
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator=terminator, quoting=quoting)
    writer.writerow(header + ["example"])
    expected_raw = []
    for row in rows:
        line = io.StringIO()
        csv.writer(line, lineterminator=terminator, quoting=quoting).writerow(row + [unique])
        expected_raw.append(line.getvalue()[: -len(terminator)])
        writer.writerow(row + [unique])
    path = write_text(directory / f"{unique}.csv", buffer.getvalue())

    summary = CsvIngestionService(database, batch_size=3).ingest(path)
    assert summary.status == "completed" and summary.rows_accepted == len(rows)
    with database.read() as session:
        stored = AlertRepository(session).list_by_source(summary.source_index)
    assert [a.raw_record for a in stored] == expected_raw
    assert all(a.source_system == "csv" and a.source_index == summary.source_index for a in stored)
    assert [a.source_doc_id for a in stored] == [str(n) for n in range(1, len(rows) + 1)]
    for alert, row in zip(stored, rows):
        (reparsed,) = csv.reader([alert.raw_record])
        assert reparsed == row + [unique]


_json_scalar = st.one_of(st.none(), st.booleans(), st.integers(-10**6, 10**6), st.text(alphabet=_TEXT, max_size=10))
_extra = st.dictionaries(st.text(alphabet=_TEXT, min_size=1, max_size=8), _json_scalar, max_size=4)


@given(
    doc_id=st.text(alphabet=_TEXT, min_size=1, max_size=20),
    index=st.sampled_from(["wazuh-alerts-4.x-2026.12.10", "wazuh-alerts-4.x-2026.12.11"]),
    alert_id=st.text(alphabet=_TEXT, min_size=1, max_size=20),
    offset_minutes=st.integers(min_value=-12 * 60, max_value=14 * 60),
    moment=st.datetimes(min_value=datetime(2000, 1, 1), max_value=datetime(2099, 12, 31)),
    extra=_extra,
    indent=st.sampled_from([None, 2]),
    ensure_ascii=st.booleans(),
)
def test_p09_wazuh_documents_and_provenance_are_preserved(
    module_db, doc_id, index, alert_id, offset_minutes, moment, extra, indent, ensure_ascii
):
    database, _ = module_db
    zone = timezone(timedelta(minutes=offset_minutes))
    timestamp = moment.replace(tzinfo=zone)
    document = {"id": alert_id, "timestamp": timestamp.isoformat(), "rule": {"id": "31101", "level": 5}, "data": extra}
    raw_text = json.dumps(document, indent=indent, ensure_ascii=ensure_ascii)
    unique_doc = f"{doc_id}-{uuid.uuid4().hex}"
    raw = RawRecord("wazuh", index, unique_doc, raw_text, RAW_FORMAT_JSON)

    with database.write() as session:
        (uid,) = AlertRepository(session).add_many([NormalizedRecord(normalize_wazuh(raw))], ingested_at=NOW, ingestion_run_id=None)
    with database.read() as session:
        alert = AlertRepository(session).get(uid)
    assert alert.raw_record == raw_text
    assert (alert.source_system, alert.source_index, alert.source_doc_id) == ("wazuh", index, unique_doc)
    assert alert.wazuh_alert_id == alert_id
    assert alert.event_timestamp == timestamp
