"""Property 2: rule_groups JSON round trip.

For any list of group tokens, the adapter emits a JSON array string that parses
back (via json.loads) to the original list.

Validates: Requirements 2.2
"""

from __future__ import annotations

import json

from hypothesis import given
from hypothesis import strategies as st

from socmation.ml.features import adapt_record
from tests.probes import probe

_groups = st.lists(st.text(max_size=16), max_size=8)
_input_form = st.sampled_from(["list", "tuple", "json_default", "json_compact", "json_indented"])


def _encode(groups: list[str], form: str):
    if form == "list":
        return list(groups)
    if form == "tuple":
        return tuple(groups)
    if form == "json_default":
        return json.dumps(groups)
    if form == "json_compact":
        return json.dumps(groups, separators=(",", ":"))
    return json.dumps(groups, indent=2, ensure_ascii=False)


@given(groups=_groups, form=_input_form)
def test_p02_rule_groups_round_trip(groups, form):
    output = adapt_record(probe("A", rule_groups=_encode(groups, form)))["rule_groups"]
    assert isinstance(output, str)
    assert json.loads(output) == groups
    assert output == json.dumps(groups)
