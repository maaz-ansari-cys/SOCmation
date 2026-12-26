"""Helpers for M5 tests: the project configuration, a brute-force case, and engine runs."""

from __future__ import annotations

from sqlalchemy import select

from socmation.cases.engine import CaseEngine
from socmation.config.loader import load_settings
from socmation.persistence.migrate import DEFAULT_CONFIG
from socmation.persistence.models import Case
from socmation.workflow.engine import WorkflowEngine
from tests.m4support import Clock, correlated

SETTINGS = load_settings(DEFAULT_CONFIG)
BRUTE_GROUPS = '["syslog", "sshd", "authentication_failures"]'
QUIET_GROUPS = '["syslog", "sshd"]'


def make_case(db, *, priority: str = "P2", groups: str = BRUTE_GROUPS, ns: str = "x", **fields) -> Case:
    """One alert in a fresh correlation group, run through the case engine with the configured checklists."""
    correlated(db, (f"{ns}-1", priority, {"seconds": 1, "agent_id": ns, "rule_groups_json": groups,
                                           "rule_id": "5712", "rule_level": 10, **fields}))
    CaseEngine(db, clock=Clock(), checklists=SETTINGS.checklists).evaluate_pending()
    with db.read() as session:
        return session.execute(select(Case).where(Case.correlation_key.like(f'%agent_id="{ns}"%'))).scalar_one()


def run_workflow(db, *, workflow=None, notifications=None, channel=None):
    return WorkflowEngine(
        db, workflow=workflow or SETTINGS.workflow, notifications=notifications or SETTINGS.notifications,
        channel=channel, clock=Clock(),
    ).process_pending()
