"""Action handlers (task 24.1; Requirements 15.2, 15.3).

Each handler receives an ``ActionContext`` and returns its outputs. Handlers
for Risk Class A and B write only SOCmation records. Every Risk Class D action
shares one handler, ``request_approval``, which creates an Approval Request and
nothing else. Handlers never change a case's status, assignee or priority.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from socmation.auth.principal import WORKFLOW
from socmation.cases.evidence import add_evidence, case_entities, enrichment_snapshot
from socmation.persistence.models import Case, DomainEvent
from socmation.persistence.repositories import CaseRepository
from socmation.workflow.approvals import create_request
from socmation.workflow.catalog import ACTION_RISK_CLASSES, RESTRICTED_ACTIONS
from socmation.workflow.notifications import Notifier, active_users_with_roles


@dataclass
class ActionContext:
    session: object
    repo: CaseRepository
    case: Case
    event: DomainEvent
    playbook_id: str
    position: int
    idempotency_key: str
    params: dict[str, str]
    now: datetime
    notifier: Notifier
    approval_expiry_hours: int


def add_case_note(ctx: ActionContext) -> dict:
    text = ctx.params.get("text", f"Playbook {ctx.playbook_id} ran for event {ctx.event.event_type}.")
    row = add_evidence(ctx.session, ctx.case.id, "note", f"workflow:{ctx.playbook_id}:{ctx.event.id}", {"text": text},
                       source="system", created_by=WORKFLOW.audit_name, at=ctx.now)
    ctx.repo.add_event(ctx.case.id, "evidence_added", WORKFLOW.audit_name,
                       {"evidence_id": row.id, "type": "note", "playbook": ctx.playbook_id}, ctx.now)
    return {"evidence_id": row.id}


def snapshot_enrichment(ctx: ActionContext) -> dict:
    content = {"entities": case_entities(ctx.session, ctx.case.id), "enrichment": enrichment_snapshot(ctx.session, ctx.case.id)}
    row = add_evidence(ctx.session, ctx.case.id, "enrichment", f"snapshot:case:{ctx.case.id}:event:{ctx.event.id}", content,
                       source="system", created_by=WORKFLOW.audit_name, at=ctx.now)
    ctx.repo.add_event(ctx.case.id, "evidence_added", WORKFLOW.audit_name,
                       {"evidence_id": row.id, "type": "enrichment", "playbook": ctx.playbook_id}, ctx.now)
    return {"evidence_id": row.id}


def notify_leads(ctx: ActionContext) -> dict:
    rows = ctx.notifier.notify(
        active_users_with_roles(ctx.session, ["lead"]), notification_type="playbook.notify_leads", case_id=ctx.case.id,
        subject=ctx.params.get("subject", f"Case {ctx.case.id} needs attention"),
        body=f"Case {ctx.case.id} ({ctx.case.priority}): {ctx.case.title}", dedup_base=f"action:{ctx.idempotency_key}",
    )
    return {"notifications": [r.id for r in rows], "suppressed": sum(r.status == "suppressed" for r in rows)}


def request_approval(ctx: ActionContext, action_name: str) -> dict:
    """The only thing a restricted action does: ask a Lead for approval. The operation itself never runs."""
    target_key = RESTRICTED_ACTIONS[action_name]
    targets = case_entities(ctx.session, ctx.case.id).get(target_key, []) if target_key else []
    params = {**ctx.params, "targets": targets}
    justification = params.pop("justification", "") or f"Requested by playbook {ctx.playbook_id}"
    row = create_request(ctx.session, ctx.repo, case=ctx.case, action_name=action_name, params=params,
                         justification=justification, requester=WORKFLOW, now=ctx.now,
                         expiry_hours=ctx.approval_expiry_hours)
    return {"approval_request_id": row.id}


HANDLERS: dict[str, Callable[[ActionContext], dict]] = {
    "add_case_note": add_case_note,
    "snapshot_enrichment": snapshot_enrichment,
    "notify_leads": notify_leads,
    **{name: (lambda ctx, _name=name: request_approval(ctx, _name)) for name in RESTRICTED_ACTIONS},
}

assert set(HANDLERS) == set(ACTION_RISK_CLASSES), "every catalogued action needs a handler"
