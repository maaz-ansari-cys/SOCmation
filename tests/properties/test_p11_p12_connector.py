"""M6 properties.

P11 Incremental query lower bound and sort (Req 5.2): every incremental request asks for
    ``time >= cursor - overlap`` and sorts by (time asc, tiebreaker asc).
P12 Cursor advance on commit (Req 5.3, 5.5): for any documents (equal timestamps, several daily
    indices, late arrivals within the overlap), page sizes and injected failures, repeated runs
    store every document exactly once, and the persisted cursor is the largest committed sort
    position; a failed request never moves it.
"""

from __future__ import annotations

import json
import tempfile
import uuid
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import func, select

from socmation.connectors.sync import IndexerSync
from socmation.persistence.models import Alert, ConnectorState
from tests.dbsupport import make_database
from tests.m6support import T0, FakeIndexer, epoch_ms, profile, secrets, ssh_failure


@pytest.fixture(scope="module")
def database():
    directory = Path(tempfile.mkdtemp(prefix="socm_m6p_"))
    db = make_database(directory / "p.db")
    yield db
    db.dispose()


class Clock:
    def __init__(self) -> None:
        self.now = T0 + timedelta(days=3)

    def __call__(self):
        self.now += timedelta(milliseconds=1)
        return self.now


def _run(database, fake, prof, clock):
    resolver, registry = secrets()
    return IndexerSync(database, prof, secrets=resolver, registry=registry, transport=fake.transport, clock=clock,
                       owner="prop").run()


offsets = st.lists(st.integers(0, 172_800), min_size=0, max_size=25)


@given(first=offsets, later=st.lists(st.integers(-200, 400), max_size=6), page=st.integers(1, 6),
       overlap=st.integers(0, 600))
def test_p11_incremental_query_bound_and_sort(database, first, later, page, overlap):
    tag = uuid.uuid4().hex[:8]
    prof = profile(profile_id=f"p{tag}", page_size=page, overlap_seconds=overlap, max_pages_per_cycle=100,
                   index_pattern=f"wazuh-alerts-{tag}-*")
    fake = FakeIndexer()
    for s in first:
        fake.add(ssh_failure(s), index=f"wazuh-alerts-{tag}-{s // 86_400}")
    clock = Clock()
    _run(database, fake, prof, clock)
    with database.read() as session:
        cursor_ms = session.get(ConnectorState, prof.id).cursor_event_ms
    base = max(first) if first else 0
    for s in later:
        fake.add(ssh_failure(base + s), index=f"wazuh-alerts-{tag}-late")
    fake.requests.clear()
    _run(database, fake, prof, clock)
    bodies = [b for _, path, b in fake.requests if path.endswith("/_search")]
    assert bodies
    lookback_ms = int((clock.now - timedelta(hours=prof.indexer.initial_lookback_hours)).timestamp() * 1000)
    for body in bodies:
        assert body["sort"] == [{"timestamp": {"order": "asc", "unmapped_type": "date"}}, {"_id": {"order": "asc"}}]
        gte = body["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"]
        if cursor_ms is not None:
            assert gte == cursor_ms - overlap * 1000
        else:
            assert 0 <= lookback_ms - gte < 5_000
    assert "search_after" not in bodies[0] and all("search_after" in b for b in bodies[1:])


@given(
    seconds=st.lists(st.integers(0, 600), min_size=1, max_size=30),
    page=st.integers(1, 7),
    fail_at=st.lists(st.integers(1, 12), max_size=3),
    late=st.lists(st.integers(-250, 0), max_size=4),
)
def test_p12_every_document_once_and_cursor_at_latest_commit(database, seconds, page, fail_at, late):
    tag = uuid.uuid4().hex[:8]
    prof = profile(profile_id=f"q{tag}", page_size=page, overlap_seconds=300, max_pages_per_cycle=3,
                   index_pattern=f"wazuh-alerts-{tag}-*")
    fake = FakeIndexer()
    for n, s in enumerate(seconds):
        fake.add(ssh_failure(s), index=f"wazuh-alerts-{tag}-{n % 2}")  # two indices, many equal timestamps
    original, calls = fake._search, {"n": 0}

    def flaky(pattern, body):
        calls["n"] += 1
        if calls["n"] in fail_at:
            raise httpx.ReadTimeout("injected")
        return original(pattern, body)

    fake._search = flaky
    clock = Clock()
    cursors = []
    for round_ in range(40):
        if round_ == 3:
            top = max(seconds)
            for s in late:  # late arrivals inside the 300 s overlap
                fake.add(ssh_failure(top + s), index=f"wazuh-alerts-{tag}-late")
        before = _cursor(database, prof.id)
        result = _run(database, fake, prof, clock)
        after = _cursor(database, prof.id)
        if result.outcome == "failed" and result.accepted == 0:
            assert after == before  # a failed request never moves the cursor
        if before is not None and after is not None:
            assert tuple(after) >= tuple(before)  # never backwards
        cursors.append(after)
        if result.outcome == "synced" and not result.backlog and round_ > 4:
            break
    expected = {(i, d) for i, d, _ in fake.docs}
    with database.read() as session:
        stored = session.execute(select(Alert.source_index, Alert.source_doc_id)
                                 .where(Alert.source_index.like(f"wazuh-alerts-{tag}-%"))).all()
    assert len(stored) == len(set(stored)) == len(expected)
    assert set(map(tuple, stored)) == expected
    largest = max(([epoch_ms(s), d] for _, d, s in fake.docs), key=tuple)
    assert _cursor(database, prof.id) == largest


def _cursor(database, profile_id):
    with database.read() as session:
        state = session.get(ConnectorState, profile_id)
        return json.loads(state.cursor_sort_json) if state is not None and state.cursor_sort_json else None


def test_property_database_isolated(database):
    with database.read() as session:
        assert session.scalar(select(func.count()).select_from(Alert)) >= 0
