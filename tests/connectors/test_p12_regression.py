"""Deterministic regression for the P12 failure: the overlap re-scan must never consume a run's page budget.

Root cause: every run restarts at ``cursor - overlap``. When the overlap window
holds more already-stored alerts than ``page_size * max_pages_per_cycle``, each
run re-read only replays inside that window, stopped at its page budget with
"more pending", and the cursor never moved: a permanent stall.
"""

from __future__ import annotations

from sqlalchemy import func, select

from socmation.connectors.sync import IndexerSync
from socmation.persistence.models import Alert, ConnectorState
from tests.m6support import FakeIndexer, profile, secrets, ssh_failure


def _run(db, fake, prof):
    resolver, registry = secrets()
    return IndexerSync(db, prof, secrets=resolver, registry=registry, transport=fake.transport).run()


def test_dense_overlap_window_still_makes_progress(db):
    fake = FakeIndexer()
    for n in range(10):
        fake.add(ssh_failure(10))  # ten alerts with one timestamp: all inside every overlap window
    prof = profile(page_size=1, max_pages_per_cycle=2, overlap_seconds=300)
    results = [_run(db, fake, prof) for _ in range(10)]
    with db.read() as session:
        stored = session.scalar(select(func.count()).select_from(Alert))
        cursor_doc = session.get(ConnectorState, "lab").cursor_doc_id
    assert stored == 10 and cursor_doc == "doc000010"
    assert not results[-1].backlog
    # each run gains at least one full page budget of new alerts until caught up
    assert [r.accepted for r in results[:5]] == [2, 2, 2, 2, 2]


def test_replay_pages_are_counted_but_do_not_limit_new_pages(db):
    fake = FakeIndexer()
    for s in range(6):
        fake.add(ssh_failure(s))
    prof = profile(page_size=2, max_pages_per_cycle=1, overlap_seconds=300)
    first = _run(db, fake, prof)
    second = _run(db, fake, prof)
    assert (first.accepted, first.pages) == (2, 1)
    assert (second.accepted, second.replayed, second.pages) == (2, 2, 2)
