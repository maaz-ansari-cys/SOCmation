"""Hypothesis strategies shared by the M2 property tests."""

from __future__ import annotations

from hypothesis import strategies as st

from socmation.config.settings import PriorityConfig
from socmation.processing.prioritization import NOT_SCOREABLE, SCORED, PriorityInput

_TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=12)

KNOWN_VALUES = {
    "rule_id": [31101, 86601, 20101, 9701, 52507, 31510, 5712, 550, 99999],
    "rule_groups": [["web", "accesslog", "attack"], ["ids", "suricata"], ["clamd", "freshclam", "virus"], ["custom"], []],
    "decoder": ["web-accesslog", "json", "snort", "freshclam", "Unknown", "sshd", "syscheck_integrity_changed"],
    "event_name": ["Web server 400 error code.", "IDS event.", "ClamAV database update",
                   "CMS (WordPress or Joomla) brute force attempt.", "Custom event"],
    "protocol": ["GET", "POST", "TCP", "UDP", "DELETE", "PROPFIND", "Unknown", "NEVER-SEEN"],
}


def feature_value(name: str):
    pools = [st.sampled_from(KNOWN_VALUES[name]), st.none()]
    if name == "rule_id":
        pools.append(st.integers(min_value=0, max_value=10**7))
    elif name == "rule_groups":
        pools.append(st.lists(_TEXT, max_size=3))
    else:
        pools.append(_TEXT)
    return st.one_of(*pools)


alert_features = st.fixed_dictionaries(
    {
        "rule_level": st.one_of(st.none(), st.integers(min_value=0, max_value=16)),
        **{name: feature_value(name) for name in KNOWN_VALUES},
    }
)


@st.composite
def priority_configs(draw):
    levels = sorted(draw(st.sets(st.integers(min_value=1, max_value=15), max_size=5)))
    increments = draw(st.lists(st.integers(min_value=0, max_value=40), min_size=len(levels) + 1, max_size=len(levels) + 1))
    points, total = [], 0
    for inc in increments:
        total += inc
        points.append(total)
    bands = [{"min_level": level, "points": p} for level, p in zip([0] + levels, points)]
    p3 = draw(st.integers(min_value=0, max_value=60))
    p2 = p3 + draw(st.integers(min_value=1, max_value=40))
    p1 = p2 + draw(st.integers(min_value=1, max_value=40))
    return PriorityConfig(
        severity_bands=bands,
        model_score_weight=draw(st.integers(min_value=0, max_value=50)),
        mitre_technique_points=draw(st.integers(min_value=0, max_value=20)),
        thresholds={"P1": p1, "P2": p2, "P3": p3},
    )


@st.composite
def priority_inputs(draw, *, scoring_status=None, in_distribution=None, wazuh_severity=None):
    status = scoring_status or draw(st.sampled_from([SCORED, NOT_SCOREABLE]))
    level = wazuh_severity if wazuh_severity is not None else draw(st.one_of(st.none(), st.integers(0, 20)))
    mitre = tuple(draw(st.lists(st.sampled_from(["T1110", "T1190", "T1078"]), max_size=2)))
    if status == NOT_SCOREABLE:
        return PriorityInput(wazuh_severity=level, scoring_status=status, mitre_ids=mitre)
    probability = draw(st.floats(min_value=0.0, max_value=1.0, allow_nan=False))
    return PriorityInput(
        wazuh_severity=level,
        scoring_status=status,
        in_distribution=in_distribution if in_distribution is not None else draw(st.booleans()),
        primary_model="logistic_regression",
        primary_probability=probability,
        primary_decision=draw(st.sampled_from([0, 1])),
        models_agree=draw(st.booleans()),
        mitre_ids=mitre,
    )
