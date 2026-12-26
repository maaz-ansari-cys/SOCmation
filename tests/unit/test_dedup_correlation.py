"""Pure M3 primitives: fingerprints, eligibility, correlation keys, windows, configuration."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from socmation.config.loader import load_settings
from socmation.config.settings import CorrelationConfig
from socmation.processing.correlation import correlation_config_version, correlation_key
from socmation.processing.dedup import FINGERPRINT_FIELDS, fingerprint, fingerprint_of, window_start
from tests.conftest import CONFIG_PATH
from tests.m3support import BASE

STRATEGIES = CorrelationConfig().key_strategies


def test_shipped_correlation_config_defaults():
    config = load_settings(CONFIG_PATH).correlation
    assert config == CorrelationConfig()
    assert (config.duplicate_window_seconds, config.correlation_window_seconds) == (300, 3600)
    assert config.key_strategies == [["agent_id", "src_ip"], ["agent_id", "rule_groups_json"]]
    assert load_settings(CONFIG_PATH).enrichment.asset_inventory_path is None


def test_fingerprint_fields_follow_requirement_7_2():
    assert FINGERPRINT_FIELDS == ("rule_id", "agent_id", "src_ip", "dst_ip", "src_user", "dst_user", "location")


def test_fingerprint_is_deterministic_and_ignores_non_fingerprint_fields():
    a = fingerprint(dict(BASE))
    b = fingerprint(dict(BASE, rule_description="changed", decoder="other", rule_level=12, full_log="x"))
    assert a.eligible and a.fingerprint == b.fingerprint == fingerprint_of(BASE)
    assert len(a.fingerprint) == 64


@pytest.mark.parametrize("field", FINGERPRINT_FIELDS)
def test_every_fingerprint_field_matters(field):
    changed = dict(BASE, **{field: "different"})
    changed.setdefault("dst_ip", None)
    assert fingerprint(changed).fingerprint != fingerprint(dict(BASE, dst_ip=None)).fingerprint


def test_missing_versus_empty_values_are_distinguished():
    assert fingerprint_of(dict(BASE, src_user=None)) != fingerprint_of(dict(BASE, src_user=""))


def test_alert_without_rule_id_is_ineligible():
    result = fingerprint(dict(BASE, rule_id=None))
    assert not result.eligible and result.fingerprint is None and "rule_id" in result.reason


def test_alert_without_entity_fields_is_ineligible():
    no_entity = {name: None for name in FINGERPRINT_FIELDS} | {"rule_id": "31101", "location": "/var/log/nginx/access.log"}
    result = fingerprint(no_entity)
    assert not result.eligible and "rule alone" in result.reason


@pytest.mark.parametrize("entity", ["agent_id", "src_ip", "dst_ip", "src_user", "dst_user"])
def test_any_single_entity_makes_an_alert_eligible(entity):
    values = {name: None for name in FINGERPRINT_FIELDS} | {"rule_id": "1", entity: "x"}
    assert fingerprint(values).eligible


def test_correlation_key_uses_first_complete_strategy():
    full = correlation_key(dict(BASE), STRATEGIES)
    assert full.strategy == ("agent_id", "src_ip") and full.key == 'agent_id="001"|src_ip="203.0.113.9"'
    fallback = correlation_key(dict(BASE, src_ip=None), STRATEGIES)
    assert fallback.strategy == ("agent_id", "rule_groups_json")
    none = correlation_key(dict(BASE, agent_id=None), STRATEGIES)
    assert none.key is None and none.strategy is None and "own group" in none.reason


def test_empty_string_does_not_satisfy_a_strategy():
    assert correlation_key(dict(BASE, src_ip="", rule_groups_json=None), STRATEGIES).key is None


def test_key_values_are_quoted_so_separators_cannot_collide():
    a = correlation_key({"agent_id": "1|src_ip=2", "src_ip": "3"}, [["agent_id", "src_ip"]]).key
    b = correlation_key({"agent_id": "1", "src_ip": '2|src_ip="3'}, [["agent_id", "src_ip"]]).key
    assert a != b


def test_window_start_is_epoch_aligned_and_requires_timezone():
    moment = datetime(2026, 12, 11, 10, 7, 59, tzinfo=timezone.utc)
    assert window_start(moment, 300) == datetime(2026, 12, 11, 10, 5, tzinfo=timezone.utc)
    assert window_start(moment, 3600) == datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
    shifted = moment.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert window_start(shifted, 300) == window_start(moment, 300)
    with pytest.raises(ValueError):
        window_start(datetime(2026, 1, 1), 300)


@pytest.mark.parametrize(
    "strategies",
    [[["target"]], [["agent_id", "original_label"]], [["scenario"]], [["duplicate_group_id"]], [["raw_record"]],
     [[]], [["agent_id", "agent_id"]], []],
)
def test_key_strategies_reject_labels_unknown_fields_and_empty_lists(strategies):
    with pytest.raises(ValidationError):
        CorrelationConfig(key_strategies=strategies)


def test_config_version_changes_with_windows_and_strategies():
    base = correlation_config_version(CorrelationConfig())
    assert base == correlation_config_version(CorrelationConfig(batch_size=5))
    assert base != correlation_config_version(CorrelationConfig(duplicate_window_seconds=60))
    assert base != correlation_config_version(CorrelationConfig(key_strategies=[["agent_id"]]))
