"""Property 1: Feature Adapter rule_id integer contract.

Non-null rule_id values are integers. The column uses int64 when no values are
missing; otherwise, it uses object dtype containing Python integers and np.nan.

Validates: Requirements 2.1, 2.6
"""

from __future__ import annotations

import math

import numpy as np
from hypothesis import given
from hypothesis import strategies as st

from socmation.ml.features import FEATURE_ORDER, adapt_batch
from tests.probes import probe

_REPRESENTATIONS = {
    "int": lambda n: n,
    "np_int64": lambda n: np.int64(n),
    "decimal_string": lambda n: str(n),
    "integral_float": lambda n: float(n),
    "np_float64": lambda n: np.float64(n),
}

# 0..10**9 keeps integral floats exact (well below 2**53).
_entry = st.one_of(
    st.tuples(st.integers(min_value=0, max_value=10**9), st.sampled_from(sorted(_REPRESENTATIONS))),
    st.sampled_from([None, float("nan")]).map(lambda null: (None, null)),
)


@given(entries=st.lists(_entry, min_size=1, max_size=8))
def test_p01_rule_id_integer_contract(entries):
    records = []
    expected = []
    for number, representation in entries:
        if number is None:
            records.append(probe("A", rule_id=representation))
            expected.append(None)
        else:
            records.append(probe("A", rule_id=_REPRESENTATIONS[representation](number)))
            expected.append(number)

    result = adapt_batch(records)
    assert result.rejections == []
    frame = result.frame
    assert list(frame.columns) == list(FEATURE_ORDER)

    column = frame["rule_id"]
    has_missing = any(value is None for value in expected)
    assert column.dtype == (object if has_missing else np.int64)

    for cell, want in zip(column.tolist(), expected):
        if want is None:
            assert isinstance(cell, float) and math.isnan(cell)
        else:
            assert isinstance(cell, int) and not isinstance(cell, bool)
            assert cell == want
            if has_missing:
                assert type(cell) is int
