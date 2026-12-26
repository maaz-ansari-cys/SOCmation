"""SOCmation design system for the Analyst UI (M7): tokens, safe text, badges, provenance labels.

Native Streamlit elements take their colours from ``.streamlit/config.toml``
(``[theme.light]`` and ``[theme.dark]``, switched with Streamlit's own theme
setting). The custom HTML, charts and table chips use theme-independent colours
(``TOKENS``, ``CHART``, ``CHIP_HEX``): the switch repaints the page without
re-running the script, so nothing may depend on the theme seen at render time.

All database or source text placed in HTML goes through ``esc`` (Requirement 20.5):
alert and log content is always rendered as inert text, never as markup.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone

import streamlit as st

# Chart series in the spirit of the Wazuh dashboard (Elastic UI visualisation palette): calm, distinct hues.
VIS_SERIES = ["#54B399", "#6092C0", "#D36086", "#9170B8", "#CA8EAE", "#D6BF57", "#B9A888", "#DA8B45", "#AA6556",
              "#E7664C"]
# Tones for KPI figures and callouts -> CSS variable holding the colour.
TONE_VAR = {"ok": "ok", "bad": "p1", "warn": "p2", "info": "info", "ml": "ml", "neutral": "muted", "teal": "teal",
            "amber": "amber", "primary": "primary", "text": "text"}

# Streamlit's named colours are mapped to the design palette in .streamlit/config.toml.
PRIORITY_COLOR = {"P1": "red", "P2": "orange", "P3": "yellow", "P4": "blue"}
TONE_COLOR = {"ok": "green", "warn": "orange", "bad": "red", "info": "blue", "neutral": "gray", "ml": "violet"}

FONT_STACK = '"Source Sans 3", "Segoe UI", system-ui, -apple-system, Roboto, sans-serif'
HEADING_STACK = '"Libre Franklin", "Segoe UI", system-ui, sans-serif'
MONO_STACK = '"Source Code Pro", ui-monospace, "Cascadia Mono", Consolas, monospace'

ML_NOTICE = (
    "Model outputs are dataset-informed classifications from the training data, not verified maliciousness. "
    "A low score is not evidence that an alert is benign."
)
OOD_NOTICE = (
    "Out of distribution (OOD) means the alert's features lie outside the models' training distribution, so the model "
    "score is excluded from priority. It is not a maliciousness verdict."
)
DASH = "\u2014"  # shown for missing display-only text; stored values are never changed


def esc(value: object) -> str:
    """Inert HTML text for any value (Requirement 20.5)."""
    return html.escape("" if value is None else str(value), quote=True)


def md_text(value: object) -> str:
    """Text for st.markdown with Markdown and HTML metacharacters neutralized."""
    text = "" if value is None else str(value)
    for ch in "\\`*_{}[]()#+-.!|<>~:$":
        text = text.replace(ch, "\\" + ch)
    return text.replace("\n", " ")


def theme_type() -> str | None:
    try:
        value = st.context.theme.type
    except Exception:  # outside a script run
        return None
    return value if value in ("light", "dark") else None


# Theme-independent tokens for the custom HTML. Streamlit's Light/Dark switch (settings menu) repaints the page
# without re-running the script, so colours picked in Python for "the current theme" go stale and break the other
# theme. Instead, panels have no fill of their own (they show Streamlit's background), neutrals are derived from
# the inherited text colour with color-mix(), and the accent colours are mid-tones that read on light and dark.
TOKENS: dict[str, str] = {
    "text": "currentColor",
    "muted": "color-mix(in srgb, currentColor 66%, transparent)",
    "outline": "color-mix(in srgb, currentColor 30%, transparent)",
    "surface-low": "color-mix(in srgb, currentColor 9%, transparent)",
    "panel": "transparent",
    "p1": "#E5484D", "p2": "#F07B2E", "p3": "#E0AC00", "p4": "#5B8FD0",
    "ok": "#1F9D55", "info": "#1E95D3", "ml": "#7065E8", "teal": "#12A594", "amber": "#E08A00",
    "primary": "#4C7DF0", "err": "#E5484D", "none": "#8B93A5",
}
# Hex colours for charts (Altair needs concrete values); the same in both themes for the same reason.
CHART = {**{k: v for k, v in TOKENS.items() if v.startswith("#")}, "text": "#7B8494"}


def css_variables(kind: str | None = None) -> str:
    """CSS custom properties for the custom HTML; identical for every theme (``kind`` is accepted and ignored)."""
    return ":root{" + "".join(f"--socm-{k}:{v};" for k, v in TOKENS.items()) + "}"


BASE_CSS = """
/* ---- App shell: dashboard panels on a grey page (native Streamlit elements, by their data-testid) ---- */
[data-testid=stMainBlockContainer]{padding-top:4.25rem;padding-bottom:3rem}
[data-testid=stMain] [data-testid=stHeading] h1{font-size:2rem;line-height:1.2;letter-spacing:-.02em;padding:0 0 .1rem}
/* Every box gets the same thin, clearly visible border. The colour is derived from the text colour, so it
   follows the Light/Dark switch without a re-run. */
[data-testid=stLayoutWrapper]>[data-testid=stVerticalBlock],[data-testid=stForm],[data-testid=stExpander] details,
[data-testid=stDataFrame],[data-testid=stTable],[data-testid=stAlertContainer]{
  border:1px solid var(--socm-outline)!important;border-radius:8px}
/* Forms laid out without a box (the sidebar search) stay borderless. */
[data-testid=stSidebar] [data-testid=stForm]{border:0!important}
[data-testid=stLayoutWrapper] [data-testid=stHeading] h3{font-size:1rem;line-height:1.4;font-weight:700;padding:0 0 .1rem}
[data-testid=stExpander] summary p{font-weight:600}
[data-baseweb=tab] p{font-weight:600}
input::-ms-reveal,input::-ms-clear{display:none}
[data-testid=stNavSectionHeader]{font-size:11px;letter-spacing:.08em;text-transform:uppercase;font-weight:700;
  color:var(--socm-muted)}
[data-testid=stSidebarNavLink][aria-current=page]{box-shadow:inset 3px 0 0 var(--socm-primary)}
/* ---- KPI tiles: big coloured figure, label underneath (Wazuh dashboard style) ---- */
.socm-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;margin:4px 0 16px}
.socm-kpi{position:relative;overflow:hidden;border:1px solid var(--socm-outline);border-radius:8px;padding:14px 10px 12px;
  background:transparent;text-align:center}
.socm-kpi::before{content:"";position:absolute;left:0;right:0;top:0;height:3px;background:var(--tone)}
.socm-kpi .v{font:700 32px/38px %(heading)s;font-variant-numeric:tabular-nums;color:var(--tone)}
.socm-kpi .k{margin-top:2px;font:600 13px/18px %(font)s;color:var(--socm-text)}
.socm-kpi .s{margin-top:2px;font:400 12px/16px %(font)s;color:var(--socm-muted)}
/* ---- Callouts: one coloured edge, plain text ---- */
.socm-note{border:1px solid var(--socm-outline);border-left:4px solid var(--tone);border-radius:6px;padding:8px 12px;
  margin:0 0 8px;background:transparent;font:400 13px/19px %(font)s;color:var(--socm-text)}
.socm-note b.t{color:var(--tone);margin-right:6px}
/* ---- Segmented bar with a dot legend ---- */
.socm-keys{display:flex;flex-wrap:wrap;gap:4px 16px;margin-top:8px;font:400 13px/18px %(font)s;color:var(--socm-text);
  font-variant-numeric:tabular-nums}
.socm-keys .muted{color:var(--socm-muted)}
.socm-dot{display:inline-block;width:9px;height:9px;border-radius:50%%;margin-right:6px;background:var(--tone)}
/* ---- Activity timeline ---- */
.socm-tl{list-style:none;margin:0;padding:0}
.socm-tl li{display:grid;grid-template-columns:12px 72px minmax(0,1fr);gap:8px;align-items:baseline;padding:7px 0;
  border-bottom:1px dashed var(--socm-outline);font:400 13px/18px %(font)s;color:var(--socm-text)}
.socm-tl li:last-child{border-bottom:0}
.socm-tl .when{font:400 12px/18px %(mono)s;color:var(--socm-muted)}
.socm-tl .fail{color:var(--socm-p1);font-weight:600}
/* ---- Processing path ---- */
.socm-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.socm-step{border:1px solid var(--socm-outline);border-top:3px solid var(--tone);border-radius:6px;padding:10px 12px;
  background:transparent}
.socm-step .k{font:700 11px/14px %(font)s;letter-spacing:.06em;text-transform:uppercase;color:var(--socm-muted)}
.socm-step .n{font:700 24px/30px %(heading)s;font-variant-numeric:tabular-nums;color:var(--tone)}
.socm-step .m{height:6px;border-radius:3px;margin:6px 0;background:var(--socm-surface-low);overflow:hidden}
.socm-step .m span{display:block;height:100%%;background:var(--tone)}
.socm-step .s{font:400 12px/16px %(font)s;color:var(--socm-muted)}
@media (max-width:1180px){.socm-steps{grid-template-columns:repeat(2,minmax(0,1fr))}}
/* ---- Source rows (telemetry) ---- */
.socm-src{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font:600 14px/20px %(font)s;color:var(--socm-text)}
.socm-pill{display:inline-block;border-radius:4px;padding:1px 8px;font:600 11px/18px %(font)s;letter-spacing:.3px;
  text-transform:uppercase;border:1px solid transparent}
/* Pills: a tint of the tone with the tone as text; readable on light and dark backgrounds alike. */
.socm-pill{--tone:var(--socm-muted);background:color-mix(in srgb,var(--tone) 16%%,transparent);color:var(--tone)}
.socm-pill.teal{--tone:var(--socm-teal)}
.socm-pill.ok{--tone:var(--socm-ok)}
.socm-pill.warn{--tone:var(--socm-p2)}
.socm-pill.bad{--tone:var(--socm-p1)}
.socm-pill.info{--tone:var(--socm-info)}
.socm-pill.neutral{--tone:var(--socm-muted)}
.socm-pill.ml{--tone:var(--socm-ml)}
.socm-pill.demo{background:transparent;border-color:var(--socm-amber);--tone:var(--socm-amber)}
.socm-pill.amber{--tone:var(--socm-amber);border-color:var(--socm-amber)}
.socm-bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--socm-surface-low);gap:2px}
.socm-bar span{display:block;height:100%%}
.socm-legend{font:400 12px/18px %(font)s;color:var(--socm-muted);font-variant-numeric:tabular-nums}
.socm-mono{font-family:%(mono)s;font-size:12px}
.socm-num{font-variant-numeric:tabular-nums}
""" % {"font": FONT_STACK, "heading": HEADING_STACK, "mono": MONO_STACK}


def inject_css() -> None:
    st.html(f"<style>{css_variables(theme_type())}{BASE_CSS}</style>")


# ----------------------------------------------------------------------------- attribution
AUTHOR = "Maaz Ansari"
AUTHOR_URL = "https://maazansari.vercel.app"
FOOTER_KEY = "socm_footer"
FOOTER_CSS = f"""
.st-key-{FOOTER_KEY}{{position:fixed;right:14px;bottom:6px;z-index:6;width:auto;padding:0;background:transparent;
  pointer-events:none}}
[data-testid=stLayoutWrapper]>[data-testid=stVerticalBlock].st-key-{FOOTER_KEY}{{border:0!important}}
.st-key-{FOOTER_KEY} .socm-footer{{font:400 11px/16px {FONT_STACK};color:var(--socm-muted);opacity:.85;white-space:nowrap}}
.st-key-{FOOTER_KEY} .socm-footer a{{color:inherit;text-decoration:underline;text-decoration-color:var(--socm-outline);
  text-underline-offset:2px;pointer-events:auto}}
.st-key-{FOOTER_KEY} .socm-footer a:hover,.st-key-{FOOTER_KEY} .socm-footer a:focus-visible{{color:var(--socm-text)}}
"""


def author_link_html() -> str:
    """The author's name as a link that opens in a new tab without giving the target page access to this one."""
    return f'<a href="{esc(AUTHOR_URL)}" target="_blank" rel="noopener noreferrer">{esc(AUTHOR)}</a>'


def attribution_footer() -> None:
    """Small fixed footer, bottom right, on every screen (sign-in included)."""
    with st.container(key=FOOTER_KEY):
        st.html(f"<style>{FOOTER_CSS}</style><div class='socm-footer'>SOCmation &middot; Developed by {author_link_html()}</div>")


# ----------------------------------------------------------------------------- text helpers


def priority_badge(priority: str | None) -> str:
    """Markdown badge for st.markdown; theme-aware through Streamlit's named colours."""
    if priority not in PRIORITY_COLOR:
        return ":gray-badge[unassessed]"
    return f":{PRIORITY_COLOR[priority]}-badge[{priority}]"


def pill(text: str, tone: str = "neutral") -> str:
    return f'<span class="socm-pill {esc(tone)}">{esc(text)}</span>'


def tone_var(tone: str) -> str:
    return f"var(--socm-{TONE_VAR.get(tone, 'text')})"


def kpi_html(items: list[tuple]) -> str:
    """KPI tiles. Each item is (label, value, sub) or (label, value, sub, tone); the tone colours the figure."""
    cells = []
    for item in items:
        label, value, sub = item[:3]
        tone = item[3] if len(item) > 3 else "text"
        cells.append(f'<div class="socm-kpi" style="--tone:{tone_var(tone)}" role="group" aria-label="{esc(label)}">'
                     f'<div class="v">{esc(value)}</div><div class="k">{esc(label)}</div><div class="s">{esc(sub)}</div></div>')
    return f'<div class="socm-kpis">{"".join(cells)}</div>'


def note_html(text: str, tone: str = "info", title: str | None = None) -> str:
    """A callout with a coloured edge. ``text`` and ``title`` are escaped."""
    head = f'<b class="t">{esc(title)}</b>' if title else ""
    return f'<div class="socm-note" style="--tone:{tone_var(tone)}">{head}{esc(text)}</div>'


def segments_html(segments: list[tuple[str, int, str]], total: int, label: str, *, decimals: int = 0) -> str:
    """Segmented bar plus dot legend. segments: (name, count, CSS colour). Shares use ``total``."""
    if not total:
        return '<div class="socm-legend">Nothing to show yet.</div>'
    spans = "".join(f'<span style="width:{100 * n / total:.3f}%;background:{color}" title="{esc(name)}: {n}"></span>'
                    for name, n, color in segments if n)
    keys = "".join(f'<span><span class="socm-dot" style="--tone:{color}"></span>{esc(name)} <b>{n}</b> '
                   f'<span class="muted">({100 * n / total:.{decimals}f}%)</span></span>' for name, n, color in segments)
    summary = ", ".join(f"{name} {n}" for name, n, _ in segments)
    return (f'<div class="socm-bar" role="img" aria-label="{esc(label)}: {esc(summary)}">{spans}</div>'
            f'<div class="socm-keys">{keys}</div>')


def priority_bar_html(counts: dict[str, int]) -> str:
    total = sum(counts.values())
    if not total:
        return '<div class="socm-legend">No assessed alerts.</div>'
    return segments_html([(p, counts.get(p, 0), f"var(--socm-{p.lower()})") for p in ("P1", "P2", "P3", "P4")], total,
                         "Priority distribution")


def palette() -> dict[str, str]:
    """Hex colours for charts drawn outside CSS (Altair); the same for the light and the dark theme."""
    return CHART


def donut_chart(rows: list[tuple[str, int, str]], *, center: str = "", height: int = 230) -> None:
    """Wazuh-style ring chart with the legend on the right. rows: (label, count, hex colour); zero rows are kept in
    the legend so the categories stay visible."""
    import altair as alt
    import pandas as pd

    frame = pd.DataFrame(rows, columns=["category", "alerts", "colour"])
    total = int(frame["alerts"].sum())
    if not total:
        st.caption("Nothing to show yet.")
        return
    frame["share"] = (frame["alerts"] / total * 100).round(1).astype(str) + "%"
    frame["position"] = range(len(frame))
    scale = alt.Scale(domain=list(frame["category"]), range=list(frame["colour"]))
    ring = alt.Chart(frame).mark_arc(innerRadius=64, outerRadius=98, padAngle=0.012, cornerRadius=2).encode(
        theta=alt.Theta("alerts:Q", stack=True),
        color=alt.Color("category:N", scale=scale, sort=list(frame["category"]),
                        legend=alt.Legend(title=None, orient="right", symbolType="circle", labelFontSize=13)),
        order=alt.Order("position:Q"),
        tooltip=[alt.Tooltip("category:N", title="Category"), alt.Tooltip("alerts:Q", title="Alerts"),
                 alt.Tooltip("share:N", title="Share")],
    )
    label = alt.Chart(pd.DataFrame({"t": [center or str(total)]})).mark_text(
        fontSize=22, fontWeight="bold", color=palette()["text"]).encode(text="t:N")
    chart = (ring + label).properties(height=height, background="transparent").configure_view(strokeWidth=0)
    st.altair_chart(chart, width="stretch")


def bar_chart(frame, colours: list[str], *, height: int = 240, x_title: str = "", y_title: str = "") -> None:
    """Stacked bar chart on a transparent background. ``frame``: index = x categories, one column per series."""
    import altair as alt

    index = frame.index.name or "category"
    series = [str(c) for c in frame.columns]
    long = frame.rename_axis(index).reset_index().melt(id_vars=index, var_name="series", value_name="value")
    many = len(frame.index) > 12
    chart = alt.Chart(long).mark_bar(cornerRadiusTopLeft=2, cornerRadiusTopRight=2).encode(
        x=alt.X(f"{index}:O", title=x_title or None, sort=list(frame.index),
                axis=alt.Axis(labelAngle=-90 if many else 0, labelOverlap=True)),
        y=alt.Y("value:Q", title=y_title or None, stack=True),
        color=alt.Color("series:N", scale=alt.Scale(domain=series, range=colours[:len(series)]),
                        legend=alt.Legend(title=None, orient="top", symbolType="circle") if len(series) > 1 else None),
        tooltip=[alt.Tooltip(f"{index}:O", title=x_title or index), alt.Tooltip("series:N", title="Series"),
                 alt.Tooltip("value:Q", title=y_title or "Value")],
    ).properties(height=height, background="transparent").configure_view(strokeWidth=0)
    st.altair_chart(chart, width="stretch")


def timeline_html(items: list[dict]) -> str:
    """Activity list with a coloured dot per kind. items: {when, text, tone, failed}."""
    if not items:
        return '<div class="socm-legend">No activity recorded yet.</div>'
    rows = "".join(
        f'<li><span class="socm-dot" style="--tone:{tone_var(i.get("tone", "neutral"))}"></span>'
        f'<span class="when">{esc(i["when"])}</span><span>{esc(i["text"])}'
        f'{" <span class=fail>" + esc(i["outcome"]) + "</span>" if i.get("outcome") else ""}</span></li>'
        for i in items)
    return f'<ul class="socm-tl">{rows}</ul>'


def steps_html(steps: list[tuple[str, object, float | None, str, str]]) -> str:
    """Processing path tiles. steps: (name, figure, fraction 0-1 or None, sub-line, tone)."""
    cells = "".join(
        f'<div class="socm-step" style="--tone:{tone_var(tone)}"><div class="k">{esc(name)}</div>'
        f'<div class="n">{esc(value)}</div>'
        f'<div class="m"><span style="width:{0 if fraction is None else max(0.0, min(1.0, fraction)) * 100:.1f}%"></span></div>'
        f'<div class="s">{esc(sub)}</div></div>'
        for name, value, fraction, sub, tone in steps)
    return f'<div class="socm-steps">{cells}</div>'


# ----------------------------------------------------------------------------- coloured table cells
# Categorical columns are shown as one coloured chip (a read-only MultiselectColumn). The text is unchanged; the
# colour names are Streamlit's theme colours, mapped to the design palette in .streamlit/config.toml.

STATUS_COLOR = {
    "new": "blue", "open": "blue", "investigating": "violet", "escalated": "orange", "resolved": "green",
    "closed": "gray", "completed": "green", "failed": "red", "halted": "orange", "running": "blue",
    "pending": "orange", "approved": "green", "rejected": "gray", "expired": "gray", "done": "green",
    "in_progress": "blue", "cancelled": "gray", "active": "green", "disconnected": "red", "never_connected": "gray",
    "success": "green", "denied": "red", "error": "red", "partial": "orange",
}
ROLE_COLOR = {"admin": "violet", "lead": "blue", "l1": "green"}


def priority_color(value: str) -> str:
    return PRIORITY_COLOR.get(value, "gray")


def level_color(value: str) -> str:
    """Wazuh rule level bands: 0-3 low, 4-6 informational, 7-11 medium, 12+ high. ``teal`` is chip-only; markdown
    badges map it to green (see ``badge_color``)."""
    try:
        level = int(value)
    except (TypeError, ValueError):
        return "gray"
    return "red" if level >= 12 else "orange" if level >= 7 else "blue" if level >= 4 else "teal"


def badge_color(name: str) -> str:
    """A colour name usable in Streamlit Markdown badges (which have no teal)."""
    return "green" if name == "teal" else name


def model_color(value: str) -> str:
    text = value.lower()
    if "ood" in text or "out of distribution" in text:
        return "violet"
    if "in distribution" in text:
        return "green"
    if "not scoreable" in text:
        return "orange"
    return "gray"


def status_color(value: str) -> str:
    key = value.strip().lower().split(" ")[0].split("(")[0].rstrip(":,-")
    return STATUS_COLOR.get(key, STATUS_COLOR.get(value.strip().lower(), "gray"))


# Chip colours (one set for both themes). Streamlit's named colours render as faint tints in tables, so chips use explicit hex:
# solid for priority (white text), a 25 % tint with normal text for everything else.
CHIP_HEX = {"red": "#DC3E42", "orange": "#E5702A", "yellow": "#C99400", "blue": "#3F7FD6", "green": "#1F9D55",
            "violet": "#6E5FE0", "gray": "#8B93A5", "teal": "#12A594"}


def chip_column(frame, column: str, color_of, *, solid: bool = False, **kwargs):
    """Turn ``frame[column]`` into one-chip cells in place and return its column configuration.

    ``color_of`` maps a cell's text to a colour name (red, orange, yellow, blue, green, violet, gray, teal).
    Display only: the text is unchanged.
    """
    values = [DASH if v is None or (isinstance(v, float) and v != v) or str(v).strip() == "" else str(v)
              for v in frame[column]]
    frame[column] = [[v] for v in values]
    options = list(dict.fromkeys(values))
    hexes = CHIP_HEX

    def colour(option: str) -> str:
        name = "gray" if option == DASH else color_of(option)
        value = hexes.get(name, hexes["gray"])
        return value if solid and option != DASH else value + "40"

    return st.column_config.MultiselectColumn(column, options=options, color=[colour(o) for o in options], **kwargs)


def fmt_time(value: datetime | None) -> str:
    if value is None:
        return DASH
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def ago(value: datetime | None, now: datetime) -> str:
    if value is None:
        return "never"
    seconds = int((now - value).total_seconds())
    if seconds < 0:
        return "in the future"
    for limit, unit, size in ((120, "s", 1), (7200, "m", 60), (172_800, "h", 3600)):
        if seconds < limit:
            return f"{seconds // size}{unit} ago"
    return f"{seconds // 86_400}d ago"


def text_or_dash(value: object) -> str:
    """Display text for a possibly missing value (None or empty becomes an em dash)."""
    return DASH if value is None or (isinstance(value, str) and not value.strip()) else str(value)


def share(part: int, whole: int) -> str:
    """Percentage of ``whole`` with one decimal; an em dash when there is nothing to divide by."""
    return DASH if not whole else f"{100 * part / whole:.1f}%"


# ----------------------------------------------------------------------------- correlation keys (display only)

KEY_LABELS = {
    "agent_id": "Agent", "agent_name": "Agent name", "agent_ip": "Agent IP", "src_ip": "Source IP",
    "dst_ip": "Destination IP", "src_user": "Source user", "dst_user": "Destination user", "rule_id": "Rule",
    "rule_groups_json": "Rule groups", "decoder": "Decoder", "location": "Location",
}
_KEY_FIELD = re.compile(r"([a-z_]+)=")
_DECODER = json.JSONDecoder()


def parse_correlation_key(key: str) -> list[tuple[str, object]] | None:
    """Decode the stored M3 form ``field=<json>|field=<json>``; None if the text is not in that form."""
    parts, position = [], 0
    while position < len(key):
        match = _KEY_FIELD.match(key, position)
        if match is None:
            return None
        try:
            value, position = _DECODER.raw_decode(key, match.end())
        except ValueError:
            return None
        parts.append((match.group(1), value))
        if position < len(key):
            if key[position] != "|":
                return None
            position += 1
            if position == len(key):
                return None
    return parts or None


def correlation_key_label(key: str | None) -> str:
    """Readable correlation basis, e.g. ``Agent 000 · Rule groups: local, syslog``. Display only.

    The stored key is never changed; anything that does not parse is shown exactly as stored.
    """
    if key is None:
        return "Own group (no complete correlation key)"
    parts = parse_correlation_key(key)
    if parts is None:
        return key
    rendered = []
    for name, value in parts:
        label = KEY_LABELS.get(name, name)
        if name == "rule_groups_json" and isinstance(value, str):
            try:
                groups = json.loads(value)
            except ValueError:
                groups = None
            if isinstance(groups, list) and all(isinstance(g, str) for g in groups):
                rendered.append(f"{label}: {', '.join(groups) if groups else DASH}")
                continue
        rendered.append(f"{label} {value}" if isinstance(value, (str, int, float)) and not isinstance(value, bool)
                        else f"{label} {json.dumps(value)}")
    return " \u00b7 ".join(rendered)


# ----------------------------------------------------------------------------- data provenance

PROVENANCE = {
    # connector status -> (label, tone, meaning)
    "current": ("Live", "ok", "connected; newest alert within the freshness limit"),
    "delayed": ("Connected - delayed", "warn", "connected, but the newest alert is older than the freshness limit; not live"),
    "no_data": ("Connected - no alerts", "info", "connected and authorized; no alert retrieved yet"),
    "connecting": ("Synchronizing", "info", "a synchronization run is in progress"),
    "pending_first_sync": ("Not synchronized", "neutral", "configured; no synchronization attempted yet"),
    "disconnected": ("Disconnected", "bad", "unreachable, failing or not synchronized recently"),
    "auth_failed": ("Authentication failed", "bad", "credentials rejected or permission missing"),
    "tls_error": ("TLS error", "bad", "certificate verification failed"),
    "config_error": ("Configuration error", "bad", "the profile or its secret is not usable"),
    "error": ("Internal error", "bad", "see the worker log"),
    "disabled": ("Disabled", "neutral", "disabled in the configuration"),
    "not_configured": ("Not configured", "neutral", "no Indexer endpoint configured"),
}
HISTORICAL = ("Historical import", "neutral", "file import (CSV, JSON, JSONL); never live telemetry")
DEMO = ("Demonstration data", "demo", "illustrative only; not SOCmation data")


def provenance(status: str) -> tuple[str, str, str]:
    return PROVENANCE.get(status, (status.replace("_", " ").capitalize(), "neutral", ""))
