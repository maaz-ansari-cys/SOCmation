"""Shared view helpers: navigation, action feedback, pagination, confirmation, safe rendering."""

from __future__ import annotations

import json
from collections.abc import Callable

import streamlit as st

from socmation.auth.principal import AuthorizationError
from socmation.auth.users import UserError
from socmation.cases.lifecycle import TransitionRejected
from socmation.cases.service import CaseError
from socmation.web.context import Context

FLASH_KEY = "_flash"
SERVICE_ERRORS = (AuthorizationError, CaseError, TransitionRejected, UserError, PermissionError, ValueError)


def go(ctx: Context, target: str, **state) -> None:
    """Switch to a registered screen; ``target`` may carry a section, e.g. ``reports#decision``."""
    name, _, section = target.partition("#")
    for key, value in state.items():
        st.session_state[key] = value
    if section:
        st.session_state[f"{name}_section"] = section
    page = getattr(ctx, "pages", {}).get(name)
    if page is None:
        st.error(f"The screen '{name}' is not available for your role.")
        return
    st.switch_page(page)


def flash(message: str, kind: str = "success") -> None:
    st.session_state.setdefault(FLASH_KEY, []).append((kind, message))


def show_flash() -> None:
    for kind, message in st.session_state.pop(FLASH_KEY, []):
        getattr(st, kind)(message)


def perform(action: Callable[[], object], success: str) -> object | None:
    """Run an authorized service call. Success is reported only after the service returned."""
    try:
        result = action()
    except SERVICE_ERRORS as error:
        code = getattr(error, "code", None) or getattr(error, "operation", None)
        st.error(f"Not done: {error}" + (f" ({code})" if code and code not in str(error) else ""))
        return None
    flash(success)
    st.rerun()
    return result


def header(title: str, caption: str = "") -> None:
    st.title(title)
    if caption:
        st.caption(caption)
    show_flash()


def pager(key: str, total: int, *, size_options=(25, 50, 100), default_size: int = 50) -> tuple[int, int]:
    """Page number and size kept in session state; returns (page, size)."""
    size = st.session_state.get(f"{key}_size", default_size)
    pages = max(1, -(-total // size))
    page = min(max(1, st.session_state.get(f"{key}_page", 1)), pages)
    st.session_state[f"{key}_page"] = page
    return page, size


def pager_controls(key: str, page: int, pages: int, total: int, *, size_options=(25, 50, 100)) -> None:
    left, mid, right, size_col = st.columns([1, 2, 1, 1.4])
    if left.button("Previous", key=f"{key}_prev", disabled=page <= 1, width="stretch"):
        st.session_state[f"{key}_page"] = page - 1
        st.rerun()
    mid.markdown(f"<div class='socm-legend' style='text-align:center;padding-top:8px'>Page {page} of {pages} "
                 f"&middot; {total} total</div>", unsafe_allow_html=True)
    if right.button("Next", key=f"{key}_next", disabled=page >= pages, width="stretch"):
        st.session_state[f"{key}_page"] = page + 1
        st.rerun()
    current = st.session_state.get(f"{key}_size", size_options[1] if len(size_options) > 1 else size_options[0])
    chosen = size_col.selectbox("Rows per page", size_options, index=list(size_options).index(current)
                                if current in size_options else 0, key=f"{key}_size_select", label_visibility="collapsed")
    if chosen != current:
        st.session_state[f"{key}_size"] = chosen
        st.session_state[f"{key}_page"] = 1
        st.rerun()


def confirm_box(key: str, label: str) -> bool:
    """Explicit confirmation for consequential actions (inside a form or dialog)."""
    return st.checkbox(label, key=key)


def raw_json(text: str | None) -> None:
    """Show source data as non-executable text (Requirement 20.5)."""
    if not text:
        st.caption("No content.")
        return
    try:
        st.code(json.dumps(json.loads(text), indent=2, ensure_ascii=False), language="json")
    except (ValueError, TypeError):
        st.code(text, language=None)


def json_value(text: str | None, default=None):
    if not text:
        return default
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return default


def can(ctx: Context, operation: str) -> bool:
    return ctx.principal is not None and ctx.principal.can(operation)
