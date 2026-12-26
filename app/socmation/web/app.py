"""SOCmation Analyst Workbench (M7). Streamlit entry point.

Run::

    streamlit run app/socmation/web/app.py -- --config config/socmation.yaml

* Sign-in is required (Requirement 18.1). The signed-in user is re-read from the
  database on every run, so a disabled account or a role change takes effect at
  the next interaction.
* The sign-in screen is the Decision Room (``decision_room``). Its "Log in" button
  is a native Streamlit button that opens the native sign-in dialog, which
  authenticates through the UserService; no credential or token passes through
  page JavaScript.
* The sign-in lasts for the browser's Streamlit session and is held only on the
  server (``st.session_state``). Nothing is stored in the browser: a reload or a new
  tab asks for the password again, and restarting the web service signs everyone out.
* Settings are re-read on every run (``web.context``); only the database pool and
  the log-redaction registry are cached.
* Authorization is enforced by the Service Layer; the UI hides actions a role
  cannot perform, but never relies on that.
"""

from __future__ import annotations

import re
from pathlib import Path

import streamlit as st

from socmation.auth.principal import Principal
from socmation.auth.users import AuthenticationError, UserService
from socmation.persistence.models import User
from socmation.persistence.database import SchemaNotCurrentError
from socmation.web import decision_room
from socmation.web.context import PRINCIPAL_KEY, Context, configure_web_logging, load_context
from socmation.web.theme import attribution_footer, inject_css, md_text
from socmation.web.navigation import screens_for
from socmation.web.views.common import go
from socmation.workflow.notifications import NotificationService

GENERIC_LOGIN_ERROR = "Invalid username or password."
SIGNED_OUT_REASON_KEY = "signed_out_reason"
LOGO = Path(__file__).resolve().parent / "static" / "socmation-logo.svg"
LOGO_ICON = Path(__file__).resolve().parent / "static" / "socmation-icon.svg"


def refresh_principal(ctx: Context) -> Principal | None:
    """Re-validate the session user against the database on every run."""
    principal = ctx.principal
    if principal is None:
        return None
    with ctx.database.read() as session:
        user = session.get(User, principal.user_id)
    if user is None or not user.is_active:
        st.session_state.pop(PRINCIPAL_KEY, None)
        st.session_state[SIGNED_OUT_REASON_KEY] = "Your account is disabled or no longer exists."
        return None
    if user.role != principal.role or user.username != principal.name:
        principal = Principal(user.username, user.role, user.id)
        st.session_state[PRINCIPAL_KEY] = principal
    return principal


@st.dialog("Log in", width="small")
def login_dialog(ctx: Context) -> None:
    """Styled like the welcome room (decision_room.PAGE_CSS); authentication is the UserService's."""
    st.caption("Sign in to SOCmation.")
    with st.form("login", border=False):
        username = st.text_input("Username", autocomplete="username")
        password = st.text_input("Password", type="password", autocomplete="current-password")
        # Enter in a field presses the form's first button, so "Log in" comes first in the page; the dialog CSS
        # (decision_room.PAGE_CSS) reverses the row so Cancel still sits on the left, as in the welcome design.
        submit_col, cancel_col = st.columns(2)
        submitted = submit_col.form_submit_button("Log in", type="primary", width="stretch")
        if cancel_col.form_submit_button("Cancel", width="stretch"):
            st.rerun()  # a full rerun closes the dialog
        if submitted:
            try:
                principal = UserService(ctx.database, min_password_length=ctx.settings.auth.min_password_length) \
                    .authenticate(username, password)
            except AuthenticationError:
                st.error(GENERIC_LOGIN_ERROR)
            else:
                st.session_state[PRINCIPAL_KEY] = principal
                st.session_state.pop(SIGNED_OUT_REASON_KEY, None)
                st.rerun()


def login(ctx: Context) -> None:
    """The sign-in screen. The dialog opens only when "Log in" is pressed."""
    decision_room.render()
    reason = st.session_state.get(SIGNED_OUT_REASON_KEY)
    if reason:
        with st.container(key=decision_room.NOTICE_KEY):
            st.warning(reason, icon=":material/info:")
    with st.container(key=decision_room.SIGNIN_KEY):
        if st.button("Log in", key="signin_open", icon=":material/login:"):
            login_dialog(ctx)
    attribution_footer()


def search(ctx: Context, query: str) -> None:
    text = query.strip()
    match = re.fullmatch(r"(?i)(?:case\s*|c-|#)(\d+)", text)
    if match:
        go(ctx, "cases", selected_case=int(match.group(1)))
    elif text:
        go(ctx, "alerts", af_text=text, alerts_page=1)


def sign_out() -> None:
    st.session_state.clear()
    st.rerun()


def sidebar(ctx: Context) -> None:
    principal = ctx.principal
    with st.sidebar:
        st.caption(f"Signed in as {md_text(principal.name)} ({principal.role})")
        with st.form("global_search", clear_on_submit=True, border=False):
            query = st.text_input("Search", placeholder="alert text, IP, rule id, agent, or case #12",
                                  label_visibility="collapsed")
            if st.form_submit_button("Search", width="stretch", icon=":material/search:"):
                search(ctx, query)
        notes = NotificationService(ctx.database).inbox(principal, unread_only=True)
        with st.popover(f"Notifications ({len(notes)} unread)", width="stretch", icon=":material/notifications:"):
            if not notes:
                st.caption("No unread notifications.")
            for note in notes[:15]:
                st.text(note["subject"])
                st.caption(f"{note['created_at']:%Y-%m-%d %H:%M} UTC" + (f" · case C-{note['case_id']}" if note["case_id"] else ""))
                cols = st.columns(2)
                if note["case_id"] and cols[0].button("Open case", key=f"note_open_{note['id']}"):
                    NotificationService(ctx.database).mark_read(principal, note["id"])
                    go(ctx, "cases", selected_case=note["case_id"])
                if cols[1].button("Mark read", key=f"note_read_{note['id']}"):
                    NotificationService(ctx.database).mark_read(principal, note["id"])
                    st.rerun()
        st.caption("Theme: Streamlit menu (top right) > Settings > Light / Dark.")
        if st.button("Sign out", width="stretch", icon=":material/logout:"):
            sign_out()


def main() -> None:
    st.set_page_config(page_title="SOCmation", page_icon=str(LOGO_ICON), layout="wide", initial_sidebar_state="expanded")
    ctx = load_context()
    configure_web_logging(ctx.settings)
    inject_css()
    try:
        ctx.database.require_current_schema()
    except SchemaNotCurrentError as exc:
        st.error(f"The database schema is not current: {exc}. Run the migrate service.")
        st.stop()
    ctx.principal = refresh_principal(ctx)
    if ctx.principal is None:
        # A one-page, hidden navigation replaces the signed-in pages, so their sidebar links disappear at sign-out.
        st.navigation([st.Page(lambda: login(ctx), title="Sign in", url_path="signin", default=True)],
                      position="hidden").run()
        return
    st.logo(str(LOGO), size="large", icon_image=str(LOGO_ICON))
    pages: dict[str, st.Page] = {}
    sections: dict[str, list] = {}
    for key, title, icon, renderer, section in screens_for(ctx.principal.role):
        pages[key] = st.Page(lambda r=renderer: r(ctx), title=title, icon=icon, url_path=key,
                             default=key == "command_center")
        sections.setdefault(section, []).append(pages[key])
    ctx.pages = pages
    navigation = st.navigation(sections, position="sidebar")
    sidebar(ctx)
    navigation.run()
    attribution_footer()


main()
