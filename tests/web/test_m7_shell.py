"""M7 shell: sign-in gate, per-run principal re-validation, role navigation, configuration reload, themes, motion."""

from __future__ import annotations

import os
import re
import time

import yaml
from streamlit.testing.v1 import AppTest

from socmation.web import decision_room, theme
from socmation.web.navigation import MODULE_TARGETS, screens_for
from tests.m4support import PASSWORD
from tests.m7support import APP, screen, text_of


def app(principal=None) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=60)
    if principal is not None:
        at.session_state["principal"] = principal
    return at.run()


LOGIN_SUBMIT = "FormSubmitter:login-Log in"


def submit_login(at: AppTest) -> AppTest:
    return next(b for b in at.button if b.key == LOGIN_SUBMIT).click().run()


def test_sign_in_is_required_and_failures_are_generic(world):
    at = app()
    assert not at.exception
    # Nothing but the welcome room and a native "Log in" button before sign-in: no pages, no credential fields yet.
    assert [b.key for b in at.button] == ["signin_open"] and not at.text_input and not at.title
    assert "principal" not in at.session_state
    at = at.button(key="signin_open").click().run()
    assert [t.label for t in at.text_input][:2] == ["Username", "Password"]
    at.text_input[0].input("lead")
    at.text_input[1].input("wrong password value")
    at = submit_login(at)
    assert [e.value for e in at.error] == ["Invalid username or password."]
    assert "principal" not in at.session_state
    at.text_input[1].input(PASSWORD)
    at = submit_login(at)
    assert at.session_state["principal"].name == "lead" and not at.exception
    assert "Command Center" in [t.value for t in at.title]


def test_sign_in_keeps_nothing_in_the_browser_and_sign_out_clears_the_session(world):
    web = APP.rsplit("app.py", 1)[0]
    for module in ("app.py", "context.py", "decision_room.py"):
        source = open(web + module, encoding="utf-8").read()
        assert "document.cookie" not in source and "localStorage" not in source and "sessionStorage" not in source
    at = app(world["people"]["lead"])
    components = [e.proto.component_name for e in at.get("bidi_component")]
    assert components == []  # signed in: no custom JavaScript component is mounted at all
    assert "_session_token" not in at.session_state and "_write_cookie" not in at.session_state  # no reload token
    at = next(b for b in at.sidebar.button if b.label == "Sign out").click().run()
    assert "principal" not in at.session_state and [b.key for b in at.button] == ["signin_open"]
    assert [e.proto.component_name for e in at.get("bidi_component")] == ["socmation_decision_room"]


def test_signed_in_shell_renders_command_center(world):
    at = app(world["people"]["lead"])
    assert not at.exception
    assert "Command Center" in [t.value for t in at.title]
    assert any("Signed in as lead (lead)" in c.value for c in at.sidebar.caption)


def test_disabled_account_is_signed_out_and_role_changes_apply(world):
    from socmation.auth.users import UserService

    people = world["people"]
    at = app(people["bob"])
    assert at.session_state["principal"].name == "bob"
    UserService(world["db"]).set_active(people["admin"], people["bob"].user_id, False)
    at.run()
    assert "principal" not in at.session_state
    assert any("disabled" in w.value for w in at.warning)
    with world["db"].write() as session:
        from socmation.persistence.models import User

        session.get(User, people["alice"].user_id).role = "lead"
    at = app(people["alice"])
    assert at.session_state["principal"].role == "lead"


def test_navigation_lists_user_management_for_admin_only():
    keys = {role: [entry[0] for entry in screens_for(role)] for role in ("l1", "lead", "admin")}
    seven = ["command_center", "alerts", "correlation", "cases", "automation", "integrations", "reports"]
    assert keys["l1"] == keys["lead"] == seven + ["about"] and keys["admin"] == seven + ["users", "about"]
    assert {entry[0]: entry[4] for entry in screens_for("l1")}["about"] == "Platform"
    assert set(MODULE_TARGETS.values()) <= {f"{k}#decision" if k == "reports" else k for k in seven} | {"reports"}


def test_user_screen_refuses_non_admins_even_if_reached(world):
    at = screen("users", world["people"]["lead"])
    assert [e.value for e in at.error] == ["User management requires the Admin role."] and not at.dataframe


def test_configuration_changes_appear_without_restart(world):
    first = screen("integrations", world["people"]["lead"])
    assert "No connector profile is configured" in text_of(first)
    data = yaml.safe_load(world["config"].read_text(encoding="utf-8"))
    data["connectors"] = [{"id": "lab", "name": "Lab Wazuh", "indexer": {
        "url": "https://wazuh.example:9200", "username": "socmation_reader", "password_secret": "WAZUH_INDEXER_PASSWORD"}}]
    world["config"].write_text(yaml.safe_dump(data), encoding="utf-8")
    os.utime(world["config"], (time.time() + 5, time.time() + 5))
    second = screen("integrations", world["people"]["lead"])
    text = text_of(second)
    assert "Lab Wazuh" in text and "Not synchronized" in text and "No connector profile is configured" not in text


def test_invalid_configuration_is_reported_not_hidden(world):
    world["config"].write_text("models: [broken", encoding="utf-8")
    at = screen("command_center", world["people"]["lead"])
    assert any("is invalid" in e.value for e in at.error) and not at.exception


def test_both_palettes_and_fallback_follow_the_active_theme():
    # Streamlit's Light/Dark switch repaints the page without re-running the script, so the custom HTML must not
    # depend on the theme seen at render time: one token set, neutrals derived from the inherited text colour.
    variables = {kind: theme.css_variables(kind) for kind in ("dark", "light", None)}
    assert len(set(variables.values())) == 1
    css = variables[None]
    for name in ("text", "muted", "outline", "surface-low"):
        value = re.search(rf"--socm-{name}:([^;]*);", css).group(1)
        assert "currentColor" in value and "#" not in value, name
    assert "--socm-panel:transparent;" in css  # panels show the active theme's own background
    config = (APP.rsplit("app", 2)[0] + ".streamlit/config.toml")
    text = open(config, encoding="utf-8").read()
    assert "[theme.light]" in text and "[theme.dark]" in text and 'redColor = "#DC2626"' in text
    assert all(f"{c}Color" in text for c in ("red", "orange", "yellow", "gray", "violet"))


def test_reduced_motion_stops_the_welcome_room_and_it_runs_no_timers(world):
    js, css = decision_room.ROOM_JS, decision_room.ROOM_CSS
    assert "prefers-reduced-motion" in css and 'matchMedia("(prefers-reduced-motion: reduce)")' in js
    assert "setInterval" not in js and "setTimeout" not in js  # one rAF loop; the ticker uses the frame clock
    assert "(!view.reduced || settling)" in js  # under reduced motion the loop ends once the orbit settles
    assert "if (!view.reduced && ticker.length > 1)" in js  # and the ticker stays on its first line
    # Signing in never depends on the component's JavaScript: the room only displays.
    assert "setTriggerValue" not in js and "Log in" not in js
    at = app()
    assert not at.exception and at.button(key="signin_open").label == "Log in"


def test_decision_room_inserts_data_as_text_only():
    js = decision_room.ROOM_JS
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "textContent" in js
    for sample in ("C-1841", "Beacon on the finance jump host", "41m", "outlook.exe"):
        assert sample not in js and sample not in decision_room.ROOM_CSS
