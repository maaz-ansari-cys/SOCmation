"""Investigation tasks and checklists (task 23; Requirements 14.1-14.3).

* ``generate_checklist`` creates tasks from every configured template whose
  conditions match the case (priority and the attached alerts' rule groups).
  It runs when a case is created, after its alerts are attached.
* A case cannot be resolved while a required task is neither done nor
  cancelled (``incomplete_required_tasks``, enforced in the lifecycle).
* Cancelling a required task needs the lead or admin role and a reason.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import select

from socmation.cases.lifecycle import priority_rank
from socmation.config.settings import ChecklistTemplate
from socmation.persistence.models import Alert, Case, CaseAlert, CaseTask

OPEN, IN_PROGRESS, DONE, CANCELLED = "open", "in_progress", "done", "cancelled"


def case_rule_groups(session, case_id: int) -> set[str]:
    values = session.execute(
        select(Alert.rule_groups_json).join(CaseAlert, CaseAlert.alert_uid == Alert.alert_uid).where(CaseAlert.case_id == case_id)
    ).scalars()
    groups: set[str] = set()
    for value in values:
        if value:
            try:
                groups.update(g for g in json.loads(value) if isinstance(g, str))
            except json.JSONDecodeError:
                pass
    return groups


def template_matches(template: ChecklistTemplate, priority: str, groups: set[str]) -> bool:
    if template.min_priority is not None and priority_rank(priority) > priority_rank(template.min_priority):
        return False
    if template.rule_groups_any and not groups.intersection(template.rule_groups_any):
        return False
    return True


def new_task(case_id: int, title: str, *, required: bool, origin: str, created_by: str, at: datetime,
             description: str | None = None, template_id: str | None = None,
             approval_request_id: int | None = None) -> CaseTask:
    return CaseTask(
        case_id=case_id, title=title, description=description, required=required, status=OPEN, origin=origin,
        template_id=template_id, approval_request_id=approval_request_id, created_by=created_by, created_at=at,
        updated_at=at, version=1,
    )


def generate_checklist(session, repo, case: Case, templates: Sequence[ChecklistTemplate], *, actor: str, at: datetime) -> list[CaseTask]:
    groups = case_rule_groups(session, case.id)
    created: list[CaseTask] = []
    for template in templates:
        if not template_matches(template, case.priority, groups):
            continue
        for item in template.tasks:
            task = new_task(case.id, item.title, required=item.required, origin="template", created_by=actor, at=at,
                            description=item.description, template_id=template.id)
            session.add(task)
            created.append(task)
    if created:
        session.flush()
        repo.add_event(case.id, "checklist_generated", actor,
                       {"templates": sorted({t.template_id for t in created}), "tasks": [t.id for t in created]}, at)
    return created


def incomplete_required_tasks(session, case_id: int) -> list[CaseTask]:
    return list(session.execute(
        select(CaseTask).where(CaseTask.case_id == case_id, CaseTask.required.is_(True), CaseTask.status.not_in([DONE, CANCELLED]))
        .order_by(CaseTask.id)
    ).scalars())


def tasks_of(session, case_id: int) -> list[CaseTask]:
    return list(session.execute(select(CaseTask).where(CaseTask.case_id == case_id).order_by(CaseTask.id)).scalars())
