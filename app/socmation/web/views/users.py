"""Admin user management through the existing UserService (argon2, audit, role checks)."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from socmation.auth.principal import USER_ROLES
from socmation.auth.users import UserService
from socmation.web import queries
from socmation.web.context import Context
from socmation.web.theme import ROLE_COLOR, chip_column, fmt_time, text_or_dash
from socmation.web.views.common import header, perform

ROLE_HELP = {"l1": "L1 analyst: works cases, assigns to self, requests approvals",
             "lead": "L2/Lead: assigns, escalation returns, closes, decides approvals",
             "admin": "Administrator: users, imports, every Lead permission except approval decisions"}


def render(ctx: Context) -> None:
    header("Users", "Accounts are managed by the UserService: only an argon2 hash is stored and every change is audited.")
    if ctx.principal.role != "admin":
        st.error("User management requires the Admin role.")
        return
    service = UserService(ctx.database, min_password_length=ctx.settings.auth.min_password_length)
    with ctx.database.read() as session:
        users = queries.all_users(session)
    frame = pd.DataFrame([{"Id": u.id, "Username": u.username, "Name": text_or_dash(u.display_name), "Role": u.role,
                           "Active": "active" if u.is_active else "disabled", "Created": fmt_time(u.created_at),
                           "Last sign-in": fmt_time(u.last_login_at)} for u in users])
    st.dataframe(frame, hide_index=True, width="stretch",
                 column_config={"Username": st.column_config.TextColumn(pinned=True),
                                "Id": st.column_config.NumberColumn(width="small"),
                                "Role": chip_column(frame, "Role", lambda r: ROLE_COLOR.get(r, "gray"), width="small"),
                                "Active": chip_column(frame, "Active", lambda v: "green" if v == "active" else "gray",
                                                      width="small")})
    create, access = st.columns(2, gap="medium")
    with create:
        with st.form("create_user", clear_on_submit=True):
            st.markdown("**Create a user**")
            username = st.text_input("Username", help="3-64 characters: lowercase letters, digits, '.', '_' or '-'")
            display = st.text_input("Display name (optional)")
            role = st.selectbox("Role", list(USER_ROLES), format_func=lambda r: f"{r}: {ROLE_HELP[r]}")
            password = st.text_input("Initial password", type="password",
                                     help=f"At least {ctx.settings.auth.min_password_length} characters")
            repeat = st.text_input("Repeat the password", type="password")
            if st.form_submit_button("Create user"):
                if password != repeat:
                    st.error("The passwords do not match.")
                else:
                    perform(lambda: service.create_user(ctx.principal, username, password, role, display_name=display or None),
                            f"User {username.strip().lower()} created.")
    with access:
        others = [u for u in users if u.id != ctx.principal.user_id]
        if not others:
            st.caption("No other accounts.")
            return
        with st.form("user_access"):
            st.markdown("**Enable or disable an account**")
            labels = {f"{u.username} ({u.role}, {'active' if u.is_active else 'disabled'})": u for u in others}
            choice = labels[st.selectbox("Account", list(labels))]
            confirm = st.checkbox("I confirm this access change")
            enable, disable = st.columns(2)
            do_enable = enable.form_submit_button("Enable")
            do_disable = disable.form_submit_button("Disable")
            if do_enable or do_disable:
                if not confirm:
                    st.error("Tick the confirmation box first.")
                else:
                    perform(lambda: service.set_active(ctx.principal, choice.id, bool(do_enable)),
                            f"{choice.username} {'enabled' if do_enable else 'disabled'}. A disabled user is signed out "
                            "at their next interaction.")
