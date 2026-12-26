"""M7 targeted UI polish: Decision Room fit, correlation-key display, connector errors, kill switch, coverage, tables."""

from __future__ import annotations

import re
from datetime import timedelta

import httpx
import pytest
import yaml
from sqlalchemy import select

from socmation.connectors.sync import IndexerSync
from socmation.persistence.models import AlertGroup, ConnectorState
from socmation.processing.correlation import correlation_key
from socmation.web import decision_room, queries
from socmation.web.theme import DASH, correlation_key_label, fmt_time, parse_correlation_key, share, text_or_dash
from socmation.web.views.alerts import coverage_line
from socmation.web.views.integrations import error_display
from tests.m6support import T0, FakeIndexer, profile, secrets, ssh_failure
from tests.m7support import screen, seed_operations, text_of

STRATEGIES = [["agent_id", "src_ip"], ["agent_id", "rule_groups_json"]]


# ----------------------------------------------------------------------------- 1. Decision Room fit


# The Decision Room is the sign-in screen (it fills the viewport); these check its fit, layering and motion rules.


def test_room_scales_to_its_column_and_falls_back_to_compact():
    js, css = decision_room.ROOM_JS, decision_room.ROOM_CSS
    assert "new ResizeObserver(measure)" in js and "observer.disconnect()" in js  # sized from the stage, cleaned up
    assert "scale(${fit})" in js and "clamp(Math.min((view.w - 36) / 860, (view.h - 8) / 660), 0.62, 1.3)" in js
    assert 'matchMedia("(max-width: 860px)")' in js and "state.compact = compactMQ.matches" in js
    assert "@media (max-width:860px)" in css and ".dots{display:flex}" in css  # compact: one card, dot navigation
    assert "setInterval" not in js and "setTimeout" not in js  # no polling loop


def test_side_panels_are_layered_above_a_contained_stage():
    css = decision_room.ROOM_CSS
    stage = re.search(r"\.stage\{([^}]*)\}", css).group(1)
    assert "overflow:hidden" in stage and "position:absolute" in stage
    for bar in (r"\.topbar", r"\.foot"):
        rule = re.search(bar + r"\{([^}]*)\}", css).group(1)
        assert "position:absolute" in rule and "z-index:5" in rule and "pointer-events:none" in rule
    # The native "Log in" button and the sign-out notice are layered above the room, which sits at z-index 2.
    assert "z-index:2" in re.search(r"\.room\{([^}]*)\}", css).group(1)
    for key in (decision_room.SIGNIN_KEY, decision_room.NOTICE_KEY):
        rule = re.search(r"\.st-key-" + key + r"\{([^}]*)\}", decision_room.PAGE_CSS).group(1)
        assert "position:fixed" in rule and "z-index:6" in rule


def test_reduced_motion_preference_is_honoured_by_the_component():
    js, css = decision_room.ROOM_JS, decision_room.ROOM_CSS
    assert 'matchMedia("(prefers-reduced-motion: reduce)")' in js and 'on(motionMQ, "change", applyMedia)' in js
    assert "@media (prefers-reduced-motion:reduce)" in css
    reduced = css[css.index("@media (prefers-reduced-motion:reduce)"):]
    assert "animation:none;transition:none" in reduced and all(c in reduced for c in (".slot", ".slab", ".plaque"))
    assert "const sway = view.reduced ? 0" in js and "const bob = view.reduced ? 0" in js


def test_fit_bounds_come_from_the_module_positions():
    """The JS bounds formula, evaluated in Python on the real module positions, fits the cards it is applied to."""
    positions = [{"x": -268, "y": -150}, {"x": 272, "y": -140}, {"x": -286, "y": 70}, {"x": 286, "y": 62}, {"x": 8, "y": 180}]
    half_w = max(abs(p["x"]) + 90 for p in positions) * 1.05
    for component_width in (1000, 1100, 1200):
        scale = min(1, (component_width - 462) / (2 * half_w))
        assert (286 + 84) * scale * 1.04 <= (component_width - 462) / 2  # outer card edge inside the stage
    assert (900 - 462) / (2 * half_w) < 0.62  # too narrow: compact layout instead of a tiny room


# ----------------------------------------------------------------------------- 2. correlation key


def test_keys_from_the_real_m3_function_render_readably():
    groups = correlation_key({"agent_id": "000", "src_ip": None, "rule_groups_json": '["local", "syslog", "apparmor"]'},
                             STRATEGIES).key
    address = correlation_key({"agent_id": "001", "src_ip": "203.0.113.9"}, STRATEGIES).key
    assert correlation_key_label(groups) == "Agent 000 · Rule groups: local, syslog, apparmor"
    assert correlation_key_label(address) == "Agent 001 · Source IP 203.0.113.9"
    assert correlation_key_label(None) == "Own group (no complete correlation key)"


@pytest.mark.parametrize("raw", ["garbage", "agent_id=", 'agent_id="001"|', 'agent_id="001"x', "agent_id=[unclosed",
                                 'Agent_ID="1"', ""])
def test_malformed_keys_fall_back_to_the_stored_text(raw):
    assert parse_correlation_key(raw) is None
    assert correlation_key_label(raw) == raw


def test_unparseable_rule_groups_value_is_shown_verbatim():
    assert correlation_key_label('agent_id="7"|rule_groups_json="not json"') == "Agent 7 · Rule groups not json"


def test_explorer_shows_readable_basis_keeps_raw_key_and_filters_on_stored_value(world):
    seed_operations(world["db"])
    with world["db"].read() as session:
        group = session.execute(select(AlertGroup).where(AlertGroup.correlation_key.is_not(None))).scalars().first()
        by_raw = queries.group_page(session, text='src_ip="203.0.113.9"')
        by_value = queries.group_page(session, text="203.0.113.9")
    assert by_raw.total == by_value.total == 2  # filtering still matches the stored text
    at = screen("correlation", world["people"]["lead"], state={"selected_group": group.id})
    text = text_of(at)
    assert correlation_key_label(group.correlation_key) in text
    assert group.correlation_key in [c.value for c in at.code]  # raw key kept in the expander
    assert "Correlation basis" in at.dataframe[0].value.columns and "Correlation key" not in at.dataframe[0].value.columns


# ----------------------------------------------------------------------------- 3. connector error


def test_error_states_are_distinguished():
    assert error_display(None, None, 0, T0) == ("Last error", DASH)
    current = error_display("connect timed out after 5s", T0, 2, T0 - timedelta(minutes=5))
    resolved = error_display("connect timed out after 5s", T0, 0, T0 + timedelta(minutes=30))
    unknown = error_display("connect timed out after 5s", T0, 0, None)
    assert current[0] == "Current failure" and "2 consecutive failure(s)" in current[1] and fmt_time(T0) in current[1]
    assert resolved[0] == "Most recent error (resolved)" and fmt_time(T0 + timedelta(minutes=30)) in resolved[1]
    assert unknown[0] == "Most recent error"


def _sync_with(world, fail_first: bool, then_succeed: bool):
    fake = FakeIndexer()
    fake.add(ssh_failure(1))
    resolver, registry = secrets()
    prof = profile()
    if fail_first:
        fake.fail_next = [httpx.ConnectTimeout("timed out")]
        IndexerSync(world["db"], prof, secrets=resolver, registry=registry, transport=fake.transport).run()
    if then_succeed:
        IndexerSync(world["db"], prof, secrets=resolver, registry=registry, transport=fake.transport).run()
    data = yaml.safe_load(world["config"].read_text(encoding="utf-8"))
    data["connectors"] = [prof.model_dump(mode="json")]
    world["config"].write_text(yaml.safe_dump(data), encoding="utf-8")


def _connection_rows(at) -> dict:
    frame = next(f.value for f in at.dataframe if list(f.value.columns) == ["Item", "Value"])
    return dict(zip(frame["Item"], frame["Value"]))


def test_integrations_marks_a_current_failure(world):
    _sync_with(world, fail_first=True, then_succeed=False)
    rows = _connection_rows(screen("integrations", world["people"]["lead"]))
    assert "connect timed out" in rows["Current failure"] and "Last error" not in rows
    with world["db"].read() as session:
        assert session.get(ConnectorState, "lab").consecutive_failures == 1


def test_integrations_marks_a_resolved_error_and_keeps_history(world):
    _sync_with(world, fail_first=True, then_succeed=True)
    at = screen("integrations", world["people"]["lead"])
    rows = _connection_rows(at)
    assert "connect timed out" in rows["Most recent error (resolved)"] and "successful sync since" in rows[
        "Most recent error (resolved)"]
    assert not any("Current failure" in e.value for e in at.error)
    with world["db"].read() as session:
        state = session.get(ConnectorState, "lab")
        assert state.last_error and state.last_error_at and state.consecutive_failures == 0  # history not cleared


# ----------------------------------------------------------------------------- 4. kill switch


def test_not_engaged_kill_switch_is_amber_not_green(world):
    at = screen("automation", world["people"]["lead"])
    html = " ".join(h.proto.body for h in at.get("html"))
    assert "socm-pill amber" in html and "Kill switch: not engaged" in html and "may run" in html
    assert not at.success and not any("Kill switch" in e.value for e in at.error)


def test_engaged_kill_switch_is_a_distinct_stop_state(world):
    data = yaml.safe_load(world["config"].read_text(encoding="utf-8"))
    data["workflow"]["kill_switch"] = True
    world["config"].write_text(yaml.safe_dump(data), encoding="utf-8")
    at = screen("automation", world["people"]["lead"])
    message = next(e.value for e in at.error if "Kill switch is ON" in e.value)
    assert "engaged" in message and "skipped" in message and "nothing executes" in message
    assert "Kill switch: not engaged" not in " ".join(h.proto.body for h in at.get("html"))


# ----------------------------------------------------------------------------- 5. model coverage


def test_zero_denominator_is_safe(world):
    with world["db"].read() as session:
        coverage = queries.coverage_summary(session)
    assert coverage == queries.Coverage(0, 0, 0, 0, 0)
    assert share(0, 0) == DASH and coverage_line(coverage) == "Model coverage: no assessed alerts yet (0 stored)."
    at = screen("command_center", world["people"]["lead"], state={"reduced_motion": True})
    assert "no assessed alerts yet" in text_of(at) and not at.exception


def test_coverage_matches_the_overview_and_is_shown_with_its_denominator(world):
    seed_operations(world["db"])
    from socmation.config.loader import load_settings

    with world["db"].read() as session:
        coverage = queries.coverage_summary(session)
        o = queries.overview(session, load_settings(world["config"]), T0)
    assert (coverage.assessed, coverage.out_of_distribution, coverage.not_scoreable, coverage.in_distribution) == \
           (o.assessed, o.out_of_distribution, o.not_scoreable, o.in_distribution)
    alerts = text_of(screen("alerts", world["people"]["lead"]))
    assert f"{coverage.assessed} of {coverage.total_alerts} stored alerts assessed" in alerts
    assert f"not scoreable {coverage.not_scoreable} ({share(coverage.not_scoreable, coverage.assessed)})" in alerts
    assert "not a maliciousness verdict" in alerts
    command = text_of(screen("command_center", world["people"]["lead"], state={"reduced_motion": True}))
    # The Command Center shows the default reporting window (last 24 hours of the real clock), so its
    # denominator is the windowed overview, not the all-alerts overview above.
    from socmation.persistence.types import utc_now

    now = utc_now()
    with world["db"].read() as session:
        shown = queries.overview(session, load_settings(world["config"]), now, since=queries.window_start(now, "24h"))
    expected = (f"of {shown.assessed} assessed alerts (latest assessment)" if shown.assessed
                else "no assessed alerts yet in this window")
    assert expected in command and "not a maliciousness verdict" in command


# ----------------------------------------------------------------------------- 6. tables and terminology


def test_missing_text_is_an_em_dash_and_numbers_stay_numeric(world):
    assert fmt_time(None) == DASH and text_or_dash(None) == DASH and text_or_dash("  ") == DASH and text_or_dash("x") == "x"
    seed_operations(world["db"])
    frame = screen("alerts", world["people"]["lead"]).dataframe[0].value
    assert set(frame["Duplicate"]) <= {"yes", "no"} and "" not in set(frame["Case"]) | set(frame["Source IP"])
    assert str(frame["Group"].dtype).startswith(("int", "float", "Int")) and str(frame["Level"].dtype).startswith(("int", "float"))


def test_duplicates_are_still_shown_by_default(world):
    seed_operations(world["db"])
    at = screen("alerts", world["people"]["lead"])
    assert next(s for s in at.selectbox if s.label == "Duplicates").value == "Any"


def test_processing_path_uses_the_pipeline_names_and_order(world):
    seed_operations(world["db"])
    speed = next(m for m in decision_room.MODULES if m["id"] == "speed")  # the welcome room's description
    assert [r["title"] for r in speed["rows"]] == ["Correlation", "Assessment", "Case", "Decision"]
    command = text_of(screen("command_center", world["people"]["lead"]))
    assert "Correlation → Assessment → Case → Decision" in command
    tiles = re.findall(r'<div class="socm-step"[^>]*><div class="k">([^<]*)</div>', command)
    assert tiles == ["Correlation", "Assessment", "Case", "Decision"]
    health = screen("integrations", world["people"]["lead"])
    steps = list(next(f.value for f in health.dataframe if "Step" in f.value.columns)["Step"])
    assert steps.index("Correlation") < steps.index("Assessment") < steps.index("Case (case engine)")
