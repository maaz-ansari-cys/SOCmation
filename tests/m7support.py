"""M7 test support: a temporary configuration + database seeded through the real services, and screen runners.

Data is created only by the existing M1-M5 services (ingestion, correlation, assessment rows as in M4 tests,
case engine, workflow engine), so the UI is tested against real records, never against fabricated view data.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from streamlit.testing.v1 import AppTest

from socmation.persistence.migrate import DEFAULT_CONFIG
from tests.conftest import PROJECT_ROOT

APP = str(PROJECT_ROOT / "app" / "socmation" / "web" / "app.py")


def write_config(directory: Path, database_path: Path, *, connectors: list | None = None, **overrides) -> Path:
    data = yaml.safe_load(Path(DEFAULT_CONFIG).read_text(encoding="utf-8"))
    data["models"]["directory"] = str(PROJECT_ROOT / "models")
    data["database"]["path"] = str(database_path)
    data["connectors"] = connectors or []
    for key, value in overrides.items():
        data[key] = value
    config_dir = directory / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    path = config_dir / "socmation.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def seed_operations(db) -> dict:
    """Two engine-created P2 cases (one brute force), workflow run: approvals pending, notifications sent."""
    from tests.m5support import QUIET_GROUPS, make_case, run_workflow

    brute = make_case(db, ns="web-a")
    quiet = make_case(db, ns="web-b", groups=QUIET_GROUPS)
    run_workflow(db)
    return {"brute": brute.id, "quiet": quiet.id}


def _screen(view: str) -> None:
    import importlib

    from socmation.web.context import load_context
    from socmation.web.theme import inject_css

    ctx = load_context()
    inject_css()
    importlib.import_module(f"socmation.web.views.{view}").render(ctx)


def screen(view: str, principal, *, state: dict | None = None, timeout: float = 60) -> AppTest:
    """Render one screen for ``principal`` (SOCMATION_CONFIG must point at the test configuration)."""
    at = AppTest.from_function(_screen, args=(view,), default_timeout=timeout)
    at.session_state["principal"] = principal
    for key, value in (state or {}).items():
        at.session_state[key] = value
    return at.run()


def text_of(at: AppTest) -> str:
    """All visible text of a run: markdown, captions, alerts, headings, metrics, html and dataframe cells."""
    parts = []
    for kind in ("title", "header", "subheader", "markdown", "caption", "info", "warning", "error", "success", "text", "code"):
        parts += [str(e.value) for e in getattr(at, kind)]
    parts += [str(e.proto.body) for e in at.get("html")]
    parts += [f"{m.label} {m.value}" for m in at.metric]
    for frame in at.dataframe:
        parts.append(frame.value.to_string())
    return "\n".join(parts)
