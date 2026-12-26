"""Property 10: Absent feature yields null.

For any source alert missing a model-feature field, the corresponding normalized
feature is null rather than a fabricated value, no normalization issue is
recorded for it, and every present feature is unaffected.

Validates: Requirements 6.4
"""

from __future__ import annotations

import copy

from hypothesis import given
from hypothesis import strategies as st

from socmation.ingestion.normalizer import CSV_FEATURE_MAP, normalize_csv_row, normalize_wazuh
from socmation.ingestion.records import RAW_FORMAT_CSV, RAW_FORMAT_JSON, RawRecord
from tests.dbsupport import FEATURES, ROW_A, WAZUH_ALERT, row_text, wazuh_text

# internal field -> Wazuh path
_WAZUH_PATHS = {
    "rule_level": ("rule", "level"),
    "rule_id": ("rule", "id"),
    "rule_groups_json": ("rule", "groups"),
    "decoder": ("decoder", "name"),
    "rule_description": ("rule", "description"),
    "protocol": ("data", "protocol"),
}
_REFERENCE = normalize_wazuh(RawRecord("wazuh", "idx", "1", wazuh_text(), RAW_FORMAT_JSON))


@given(absent=st.sets(st.sampled_from(sorted(_WAZUH_PATHS))), how=st.sampled_from(["delete", "null"]))
def test_p10_wazuh_absent_features_are_null(absent, how):
    document = copy.deepcopy(WAZUH_ALERT)
    for field in absent:
        parent, key = _WAZUH_PATHS[field]
        if how == "delete":
            del document[parent][key]
        else:
            document[parent][key] = None
    alert = normalize_wazuh(RawRecord("wazuh", "idx", "1", wazuh_text(document), RAW_FORMAT_JSON))
    assert alert.issues == ()
    for field in _WAZUH_PATHS:
        assert getattr(alert, field) == (None if field in absent else getattr(_REFERENCE, field))


@given(absent=st.sets(st.sampled_from(FEATURES)))
def test_p10_csv_empty_features_are_null(absent):
    header = list(FEATURES)
    values = ["" if column in absent else ROW_A[column] for column in header]
    reference_values = [ROW_A[column] for column in header]
    result = normalize_csv_row(RawRecord("csv", "csv:x", "1", row_text(values), RAW_FORMAT_CSV), header, values)
    reference = normalize_csv_row(
        RawRecord("csv", "csv:x", "1", row_text(reference_values), RAW_FORMAT_CSV), header, reference_values
    ).alert
    assert result.alert.issues == ()
    for column, field in CSV_FEATURE_MAP.items():
        assert getattr(result.alert, field) == (None if column in absent else getattr(reference, field))
