"""Platform > About: attribution, licence and contact. Static text only; reads nothing from the database."""

from __future__ import annotations

import streamlit as st

from socmation.web.context import Context
from socmation.web.theme import AUTHOR, AUTHOR_URL, author_link_html
from socmation.web.views.common import header


def render(ctx: Context) -> None:
    header("About", "SOCmation: Wazuh-connected alert analysis and case management.")
    with st.container(border=True):
        st.html(f"<p>Developed by {author_link_html()}.</p>"
                "<p>Released under the MIT License. Model scores are dataset-informed classifications, "
                "not verdicts; SOCmation never performs containment actions itself.</p>")
        st.link_button(f"Contact {AUTHOR}", AUTHOR_URL, icon=":material/open_in_new:")
