"""Inspection probe records and their recorded scores.

Scores are P(class 1) recorded during the read-only inspection with
scikit-learn 1.6.1. Probes A and B were printed to 6 decimal places, probes C,
D and E to 4. The tolerances below are fixed and must not be widened.
"""

from __future__ import annotations

import numpy as np

PROBES: dict[str, dict] = {
    "A": {
        "rule_level": 5,
        "rule_id": 31101,
        "rule_groups": '["web", "accesslog", "attack"]',
        "decoder": "web-accesslog",
        "event_name": "Web server 400 error code.",
        "protocol": "GET",
    },
    "B": {
        "rule_level": 3,
        "rule_id": 52507,
        "rule_groups": '["clamd", "freshclam", "virus"]',
        "decoder": "freshclam",
        "event_name": "ClamAV database update",
        "protocol": np.nan,
    },
    "C": {
        "rule_level": 7,
        "rule_id": 550,
        "rule_groups": '["ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"]',
        "decoder": "syscheck_integrity_changed",
        "event_name": "Integrity checksum changed.",
        "protocol": np.nan,
    },
    "D": {
        "rule_level": 10,
        "rule_id": 5712,
        "rule_groups": '["syslog", "sshd", "authentication_failures"]',
        "decoder": "sshd",
        "event_name": "sshd: brute force trying to get access to the system. Non existent user.",
        "protocol": np.nan,
    },
    "E": {
        "rule_level": 3,
        "rule_id": 99999,
        "rule_groups": '["custom"]',
        "decoder": "web-accesslog",
        "event_name": "Custom event",
        "protocol": "GET",
    },
}

EXPECTED_SCORES: dict[str, dict[str, float]] = {
    "A": {"logistic_regression": 0.999903, "decision_tree": 0.999842, "random_forest": 0.998373},
    "B": {"logistic_regression": 0.004482, "decision_tree": 0.017311, "random_forest": 0.018020},
    "C": {"logistic_regression": 0.2628, "decision_tree": 0.0136, "random_forest": 0.1415},
    "D": {"logistic_regression": 0.5340, "decision_tree": 0.0136, "random_forest": 0.1740},
    "E": {"logistic_regression": 0.9680, "decision_tree": 0.1047, "random_forest": 0.6618},
}

TOLERANCES: dict[str, float] = {"A": 1e-6, "B": 1e-6, "C": 5e-5, "D": 5e-5, "E": 5e-5}

MODEL_NAMES = ("logistic_regression", "decision_tree", "random_forest")


def probe(name: str, **overrides) -> dict:
    record = dict(PROBES[name])
    record.update(overrides)
    return record
