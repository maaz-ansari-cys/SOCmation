"""Property 3: Missing feature passthrough.

For any alert with a given model feature absent, the adapter output carries a
null (np.nan) for that feature, so the pipeline imputer supplies the training
fill value. Other features are unchanged.

Validates: Requirements 2.3
"""

from __future__ import annotations

import math

import numpy as np
import pandas as pd
from hypothesis import given
from hypothesis import strategies as st

from socmation.ml.features import FEATURE_ORDER, adapt_record, to_frame
from tests.probes import probe

_NULLS = {"None": None, "float_nan": float("nan"), "np_nan": np.nan, "pd_NA": pd.NA, "pd_NaT": pd.NaT, "absent": ...}


@given(
    base=st.sampled_from(["A", "B", "C", "D", "E"]),
    nulled=st.dictionaries(st.sampled_from(FEATURE_ORDER), st.sampled_from(sorted(_NULLS)), max_size=6),
)
def test_p03_missing_features_become_nan_and_others_unchanged(base, nulled):
    record = probe(base)
    for feature, null_name in nulled.items():
        if null_name == "absent":
            del record[feature]
        else:
            record[feature] = _NULLS[null_name]

    reference = adapt_record(probe(base))
    adapted = adapt_record(record)
    frame = to_frame([adapted])

    for feature in FEATURE_ORDER:
        cell = frame[feature].iloc[0]
        if feature in nulled:
            assert adapted[feature] is np.nan
            assert isinstance(cell, float) and math.isnan(cell)
        elif isinstance(reference[feature], float) and math.isnan(reference[feature]):
            assert isinstance(cell, float) and math.isnan(cell)
        else:
            assert adapted[feature] == reference[feature]
            assert cell == reference[feature]
