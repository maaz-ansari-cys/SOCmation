"""Attribution: the persistent footer, the Platform > About entry and the licence."""

from __future__ import annotations

import re

from streamlit.testing.v1 import AppTest

from socmation.web.theme import AUTHOR_URL
from tests.conftest import PROJECT_ROOT
from tests.m7support import APP, screen, text_of

FOOTER = "SOCmation &middot; Developed by"
LINK = f'<a href="{AUTHOR_URL}" target="_blank" rel="noopener noreferrer">Maaz Ansari</a>'


def run_app(principal=None) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=60)
    if principal is not None:
        at.session_state["principal"] = principal
    return at.run()


def footers(at: AppTest) -> list[str]:
    return [str(e.proto.body) for e in at.get("html") if "<div class='socm-footer'>" in str(e.proto.body)]


def test_footer_is_shown_once_on_the_sign_in_page_and_on_every_signed_in_screen(world):
    for principal in (None, world["people"]["alice"], world["people"]["admin"]):
        at = run_app(principal)
        assert not at.exception
        (footer,) = footers(at)
        assert FOOTER in footer and LINK in footer
        assert "position:fixed" in footer and "bottom:6px" in footer  # small, bottom right, not a watermark


def test_about_entry_in_platform_links_to_the_author(world):
    at = screen("about", world["people"]["alice"])
    assert not at.exception and "About" in [t.value for t in at.title]
    assert LINK in text_of(at)
    (button,) = [b for b in at.get("link_button")]
    assert button.proto.url == AUTHOR_URL and "Maaz Ansari" in button.proto.label


def test_mit_licence_names_the_author():
    text = (PROJECT_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("MIT License") and re.search(r"Copyright \(c\) \d{4} Maaz Ansari", text)
    assert "MIT License" in (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
