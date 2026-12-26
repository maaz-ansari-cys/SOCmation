"""M3 properties 13-20.

P13 Exact-replay idempotence (Req 7.1): ingesting the same source records any number of times stores each once.
P14 Fingerprint determinism (Req 7.2): equal fingerprint fields give equal fingerprints; others are ignored.
P15 Duplicate linking and counting (Req 7.3, 7.4): N same-fingerprint alerts in one duplicate window
    give exactly one original with occurrence_count N; all N are retained.
P16 Group assignment totality (Req 8.1): every processed non-duplicate alert is in exactly one group.
P17 Correlation key determinism (Req 8.2): the key is a function of the configured fields only.
P18 Grouping order independence (Req 8.3): any arrival and processing order gives the same grouping.
P19 Group aggregates (Req 8.4): alert_count, first_seen and last_activity match the member alerts.
P20 Missing enrichment stays empty (Req 9.4): no source data means no enrichment value.
"""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import select

from socmation.config.settings import CorrelationConfig
from socmation.ingestion.csv_ingest import CsvIngestionService
from socmation.persistence.models import Alert, AlertGroup
from socmation.persistence.repositories import AlertRepository, CorrelationRepository
from socmation.processing.correlation import correlation_key
from socmation.processing.correlation_service import AlertCorrelationService, reference_time
from socmation.processing.dedup import FINGERPRINT_FIELDS, fingerprint
from socmation.processing.enrichment import AssetInventory
from tests.dbsupport import FEATURES, build_csv, make_database, write_text
from tests.m3support import insert, wazuh_alert

CONFIG = CorrelationConfig()
_TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"), max_size=8)
_maybe = st.one_of(st.none(), _TEXT)


@pytest.fixture(scope="module")
def dbs():
    directory = Path(tempfile.mkdtemp(prefix="socm_m3p_"))
    databases = [make_database(directory / f"p{i}.db") for i in range(2)]
    yield databases, directory
    for database in databases:
        database.dispose()


def _service(database):
    return AlertCorrelationService(database, CONFIG)


def _ns() -> str:
    return uuid.uuid4().hex[:12]


# rule_id determines rule_groups (as in Wazuh), so alerts sharing a fingerprint share every key strategy.
RULES = {"5710": '["sshd", "authentication_failed"]', "5712": '["sshd", "authentication_failures"]', "550": '["syscheck"]'}


@st.composite
def alert_specs(draw, max_size=10):
    agents = draw(st.lists(st.sampled_from(["A", "B", None]), min_size=1, max_size=max_size))
    specs = []
    for n, agent in enumerate(agents):
        rule = draw(st.sampled_from(sorted(RULES)))
        specs.append({
            "doc": f"d{n}",
            "agent": agent,
            "src_ip": draw(st.sampled_from(["198.51.100.1", "198.51.100.2", None])),
            "rule_id": rule,
            "seconds": draw(st.one_of(st.integers(0, 7199), st.none())),
        })
    return specs


def _records(specs, ns):
    records = []
    for s in specs:
        agent = f"{ns}-{s['agent']}" if s["agent"] else None
        # location carries the namespace so fingerprints never match across Hypothesis examples
        # sharing the module database (agent-less alerts are still eligible through src_ip).
        records.append(wazuh_alert(
            s["doc"], seconds=s["seconds"], index=f"idx-{ns}", agent_id=agent, agent_name=agent, agent_ip=None,
            src_ip=s["src_ip"], rule_id=s["rule_id"], rule_groups_json=RULES[s["rule_id"]], location=f"/var/log/{ns}",
        ))
    return records


def _alerts(database, ns):
    with database.read() as session:
        return {a.source_doc_id: a for a in session.execute(select(Alert).where(Alert.source_index == f"idx-{ns}")).scalars()}


def _effective_partition(database, ns):
    """Groups as sets of doc ids; a duplicate counts in its original's group."""
    alerts = _alerts(database, ns)
    by_uid = {a.alert_uid: a for a in alerts.values()}
    groups: dict[int, set[str]] = {}
    for doc, alert in alerts.items():
        owner = by_uid[alert.is_duplicate_of] if alert.is_duplicate_of else alert
        groups.setdefault(owner.group_id, set()).add(doc)
    return {frozenset(g) for g in groups.values()}


def _duplicate_clusters(database, ns):
    alerts = _alerts(database, ns)
    by_uid = {a.alert_uid: a for a in alerts.values()}
    clusters: dict[str, set[str]] = {}
    for doc, alert in alerts.items():
        root = by_uid[alert.is_duplicate_of].source_doc_id if alert.is_duplicate_of else doc
        clusters.setdefault(root, set()).add(doc)
    return {frozenset(c) for c in clusters.values()}


# ----------------------------------------------------------------------------- P13


@given(rows=st.lists(st.lists(_TEXT, min_size=6, max_size=6), min_size=1, max_size=6), repeats=st.integers(2, 4))
def test_p13_exact_replay_idempotence(dbs, rows, repeats):
    (database, _), directory = dbs
    header = list(FEATURES) + ["example"]
    unique = _ns()
    path = write_text(directory / f"{unique}.csv", build_csv(header, [r + [unique] for r in rows]))
    summaries = [CsvIngestionService(database).ingest(path) for _ in range(repeats)]
    with database.read() as session:
        assert AlertRepository(session).count(summaries[0].source_index) == len(rows)
    assert summaries[0].rows_accepted == len(rows)
    assert all(s.rows_accepted == 0 and s.rows_replayed == len(rows) for s in summaries[1:])


# ----------------------------------------------------------------------------- P14, P17


_fields = st.fixed_dictionaries({name: _maybe for name in FINGERPRINT_FIELDS + ("rule_groups_json", "decoder", "agent_name")})


@given(values=_fields, noise=st.fixed_dictionaries({"decoder": _maybe, "rule_level": st.integers(0, 15), "full_log": _maybe}))
def test_p14_fingerprint_determinism(values, noise):
    first = fingerprint(dict(values))
    again = fingerprint(dict(values))
    with_noise = fingerprint(dict(values, **noise))
    assert first == again
    assert first.fingerprint == with_noise.fingerprint and first.eligible == with_noise.eligible
    assert first.eligible == (values["rule_id"] is not None and any(
        values[f] is not None for f in ("agent_id", "src_ip", "dst_ip", "src_user", "dst_user")))


@given(values=_fields, other=_maybe)
def test_p17_correlation_key_determinism(values, other):
    key = correlation_key(dict(values), CONFIG.key_strategies)
    assert key == correlation_key(dict(values), CONFIG.key_strategies)
    assert key == correlation_key(dict(values, decoder=other, location=other), CONFIG.key_strategies)
    if key.key is not None:
        assert all(values[f] not in (None, "") for f in key.strategy)


# ----------------------------------------------------------------------------- P15


@given(offsets=st.lists(st.integers(0, 299), min_size=1, max_size=8), split=st.integers(0, 8))
def test_p15_duplicate_linking_and_counting(dbs, offsets, split):
    (database, _), _ = dbs
    ns = _ns()
    records = [
        wazuh_alert(f"d{n}", seconds=o, index=f"idx-{ns}", agent_id=ns, location=f"/var/log/{ns}")
        for n, o in enumerate(offsets)
    ]
    insert(database, *records[:split])
    _service(database).process_pending()
    insert(database, *records[split:])
    _service(database).process_pending()
    alerts = list(_alerts(database, ns).values())
    originals = [a for a in alerts if a.is_duplicate_of is None]
    assert len(alerts) == len(offsets)
    assert len(originals) == 1 and originals[0].occurrence_count == len(offsets)
    assert all(a.is_duplicate_of == originals[0].alert_uid and a.occurrence_count == 1 for a in alerts if a is not originals[0])


# ----------------------------------------------------------------------------- P16, P19


@given(specs=alert_specs())
def test_p16_p19_group_totality_and_aggregates(dbs, specs):
    (database, _), _ = dbs
    ns = _ns()
    insert(database, *_records(specs, ns))
    _service(database).process_pending()
    alerts = _alerts(database, ns)
    with database.read() as session:
        repo = CorrelationRepository(session)
        for alert in alerts.values():
            processing = repo.processing_for(alert.alert_uid)
            if alert.is_duplicate_of is None:
                assert alert.group_id is not None and processing.group_status in ("grouped", "own_group")
            else:
                assert alert.group_id is None and processing.group_status == "not_grouped_duplicate"
        for group_id in {a.group_id for a in alerts.values() if a.group_id is not None}:
            group = session.get(AlertGroup, group_id)
            members = repo.group_members(group_id)
            times = [reference_time(m)[1] for m in members]
            assert group.alert_count == len(members) >= 1
            assert group.first_seen == min(times) and group.last_activity == max(times)
            assert all(group.window_start <= t < group.window_end for t in times)
            if group.correlation_key is None:
                assert len(members) == 1


# ----------------------------------------------------------------------------- P18


@given(specs=alert_specs(max_size=8), data=st.data())
def test_p18_grouping_is_order_independent(dbs, specs, data):
    (first_db, second_db), _ = dbs
    ns_first, ns_second = _ns(), _ns()
    order = data.draw(st.permutations(range(len(specs))))
    split = data.draw(st.integers(0, len(specs)))

    # Database 1: everything at once. Database 2: a different arrival order, processed in two rounds.
    records_one = _records(specs, ns_first)
    insert(first_db, *records_one)
    _service(first_db).process_pending()

    renamed = [dict(s) for s in specs]
    records_two = _records(renamed, ns_second)
    reordered = [records_two[i] for i in order]
    insert(second_db, *reordered[:split])
    _service(second_db).process_pending()
    insert(second_db, *reordered[split:])
    _service(second_db).process_pending()

    assert _effective_partition(first_db, ns_first) == _effective_partition(second_db, ns_second)
    assert _duplicate_clusters(first_db, ns_first) == _duplicate_clusters(second_db, ns_second)


# ----------------------------------------------------------------------------- P20


@given(
    agent=st.one_of(st.none(), st.sampled_from(["known", "unknown"])),
    src=st.one_of(st.none(), st.just("198.51.100.7")),
    owner=st.sampled_from(["", "Web team"]),
    criticality=st.sampled_from(["", "high"]),
)
def test_p20_missing_enrichment_stays_empty(dbs, agent, src, owner, criticality):
    (database, _), directory = dbs
    ns = _ns()
    inventory_path = directory / f"inv-{ns}.csv"
    inventory_path.write_text(f"match_field,match_value,owner,criticality\nagent_id,{ns}-known,{owner},{criticality}\n", encoding="utf-8")
    inventory = AssetInventory.load(inventory_path)
    agent_id = f"{ns}-{agent}" if agent else None
    uids = insert(database, wazuh_alert(
        "e", index=f"idx-{ns}", agent_id=agent_id, agent_name=None, agent_ip=None, src_ip=src, location=f"/var/log/{ns}",
    ))
    AlertCorrelationService(database, CONFIG, asset_inventory=inventory).process_pending()
    with database.read() as session:
        values = {(e.source, e.attribute) for e in CorrelationRepository(session).enrichments_for(uids["e"])}
    asset = {a for s, a in values if s == "asset_inventory"}
    history = {a for s, a in values if s == "internal_history"}
    if agent == "known":
        assert asset == {"matched_on"} | ({"owner"} if owner else set()) | ({"criticality"} if criticality else set())
    else:
        assert asset == set()
    assert ("agent_id.prior_alert_count" in history) == (agent_id is not None)
    assert ("src_ip.prior_alert_count" in history) == (src is not None)
    assert not any(a.endswith("first_seen") for a in history if a.startswith("agent_id")) or agent_id is not None
