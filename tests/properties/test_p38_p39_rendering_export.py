"""M7 properties.

P38 Content rendered non-executable (Req 20.5): for any text, the HTML used by the Analyst UI contains no markup
    from that text, and the Markdown text helper leaves no Markdown or HTML control characters unescaped.
P39 CSV formula neutralization (Req 21.2): for any value, the exported CSV cell never starts (after leading
    spaces) with a spreadsheet formula character, and stripping the added quote gives back the original value.
"""

from __future__ import annotations

import csv
import io
import re

from hypothesis import given
from hypothesis import strategies as st

from socmation.web.export import FORMULA_PREFIXES, csv_text, neutralize
from socmation.web.theme import esc, kpi_html, md_text, pill

TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=200)
HOSTILE = st.one_of(TEXT, st.sampled_from(["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"'><svg/onload=1>",
                                           "[x](javascript:alert(1))", ":red[pwn]", "**bold** `code`"]))


@given(value=HOSTILE)
def test_p38_ui_html_is_inert(value):
    for fragment in (esc(value), pill(value, "ok"), kpi_html([(value, value, value)])):
        assert not re.search(r"<\s*(script|img|svg|iframe|a)\b", fragment, re.I)
    escaped = esc(value)
    assert "<" not in escaped and ">" not in escaped and '"' not in escaped
    md = md_text(value)
    assert not re.search(r"(?<!\\)[\[\]`*<>:]", md)


@given(value=st.one_of(TEXT, st.integers(), st.floats(allow_nan=False), st.none()))
def test_p39_csv_cells_are_never_formulas(value):
    cell = neutralize(value)
    original = "" if value is None else str(value)
    assert not cell.lstrip(" \u00a0").startswith(FORMULA_PREFIXES)
    assert cell == original or (cell == "'" + original and original.lstrip(" \u00a0").startswith(FORMULA_PREFIXES))
    parsed = list(csv.reader(io.StringIO(csv_text([[value]], ("v",)))))
    assert parsed[1][0] == cell.replace("\r\n", "\n") or parsed[1][0] == cell
