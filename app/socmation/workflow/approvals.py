"""Approvals for restricted actions (task 25.1; Requirements 16.1-16.5).

* An Approval Request exists only for a Risk Class D action. It records the
  requester, the action, its parameters and targets, the justification and an
  expiry time (``workflow.approval_expiry_hours``).
* Only the L2/Lead role may decide (``approval.decide``), and never the user
  who requested it (separation of duties, also a database CHECK).
* Approving creates a required manual-execution task on the case. SOCmation
  never performs the disruptive operation itself: no code path exists that
  isolates hosts, disables accounts, changes firewalls, blocks addresses or
  runs commands. A human performs the action in the authorised tool and
  completes the task.
* A request past its expiry cannot be decided; ``expire_pending`` marks it expired.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import select

from socmation.audit.writer import AuditWriter
from socmation.auth.principal import WORKFLOW, Principal
from socmation.cases.lifecycle import ACTIVE
from socmation.cases.service import CaseError, CaseService, RecordView
from socmation.cases.tasks import new_task
from socmation.persistence.database import Database
from socmation.persistence.models import ApprovalRequest, Case
from socmation.persistence.repositories import CaseRepository
from socmation.persistence.types import utc_now
from socmation.workflow.catalog import RESTRICTED_ACTIONS
from socmation.workflow.events import APPROVAL_DECIDED, APPROVAL_REQUESTED, emit

PENDING, APPROVED, REJECTED, EXPIRED = "pending", "approved", "rejected", "expired"


def create_request(
    session, repo: CaseRepository, *, case: Case, action_name: str, params: dict, justification: str,
    requester: Principal, now: datetime, expiry_hours: int, action_run_id: int | None = None,
) -> ApprovalRequest:
    if action_name not in RESTRICTED_ACTIONS:
        raise CaseError("not_restricted", f"{action_name!r} is not a restricted action; approvals apply only to {sorted(RESTRICTED_ACTIONS)}")
    if not justification.strip():
        raise CaseError("justification_required", "an approval request requires a justification")
    if case.status not in ACTIVE:
        raise CaseError("case_not_active", f"case {case.id} is {case.status}")
    row = ApprovalRequest(
        case_id=case.id, action_name=action_name, params_json=json.dumps(params, sort_keys=True, default=str),
        justification=justification.strip(), requested_by=requester.audit_name, requester_user_id=requester.user_id,
        action_run_id=action_run_id, status=PENDING, expires_at=now + timedelta(hours=expiry_hours), created_at=now,
    )
    session.add(row)
    session.flush()
    repo.add_event(case.id, "approval_requested", requester.audit_name,
                   {"approval_request_id": row.id, "action": action_name, "justification": row.justification}, now)
    AuditWriter(session).append(
        actor=requester.audit_name, actor_role=requester.role, action="approval.request", target_type="approval",
        target_id=row.id, detail={"case_id": case.id, "action": action_name, "expires_at": row.expires_at.isoformat()}, at=now,
    )
    emit(session, APPROVAL_REQUESTED, case.id, {"approval_request_id": row.id, "action": action_name}, now)
    return row


def manual_task_description(row: ApprovalRequest) -> str:
    return (
        f"Approved restricted action '{row.action_name}' (approval request {row.id}). "
        f"Parameters: {row.params_json}. SOCmation does not perform this action: carry it out manually in the "
        "authorised tool, then record the result and complete this task."
    )


class ApprovalService:
    def __init__(self, database: Database, *, expiry_hours: int = 24, clock: Callable[[], datetime] = utc_now) -> None:
        self.database = database
        self.expiry_hours = expiry_hours
        self.clock = clock
        self._cases = CaseService(database, clock=clock)

    def request(self, actor: Principal, case_id: int, action_name: str, *, justification: str,
                params: dict | None = None) -> RecordView:
        """An analyst asks for a restricted action on a case."""

        def operation(session, repo, now):
            case = CaseService._load(repo, case_id, None)
            row = create_request(session, repo, case=case, action_name=action_name, params=params or {},
                                 justification=justification, requester=actor, now=now, expiry_hours=self.expiry_hours)
            return RecordView(row.id, case.id, row.status)

        return self._cases._run(actor, "approval.request", "approval.request", case_id, operation, to_view=None)

    def decide(self, actor: Principal, approval_id: int, *, approve: bool, comment: str) -> RecordView:
        """Approve or reject. Approval creates a required manual-execution task (Requirement 16.4)."""

        def operation(session, repo, now):
            row = session.get(ApprovalRequest, approval_id)
            if row is None:
                raise CaseError("unknown_approval", f"approval request {approval_id} does not exist")
            if row.status != PENDING:
                raise CaseError("approval_not_pending", f"approval request {approval_id} is {row.status}")
            if now >= row.expires_at:
                raise CaseError("approval_expired", f"approval request {approval_id} expired at {row.expires_at.isoformat()}")
            if row.requester_user_id is not None and row.requester_user_id == actor.user_id:
                raise CaseError("separation_of_duties", "the requester of an approval cannot decide it")
            if not comment.strip():
                raise CaseError("comment_required", "a decision comment is required")
            case = CaseService._load(repo, row.case_id, None)
            detail = {"approval_request_id": row.id, "action": row.action_name, "decision": APPROVED if approve else REJECTED,
                      "comment": comment.strip()}
            if approve:
                if case.status not in ACTIVE:
                    raise CaseError("case_not_active", f"case {case.id} is {case.status}; reject the request instead")
                task = new_task(case.id, f"Manual action: {row.action_name}", required=True, origin="approval",
                                created_by=actor.audit_name, at=now, description=manual_task_description(row),
                                approval_request_id=row.id)
                session.add(task)
                session.flush()
                row.manual_task_id = task.id
                detail["manual_task_id"] = task.id
            row.status = APPROVED if approve else REJECTED
            row.decided_by_user_id, row.decided_at, row.decision_comment = actor.user_id, now, comment.strip()
            repo.add_event(case.id, "approval_decided", actor.audit_name, detail, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="approval.decide", target_type="approval",
                target_id=row.id, detail=detail, at=now,
            )
            emit(session, APPROVAL_DECIDED, case.id, detail, now)
            return RecordView(row.id, case.id, row.status)

        return self._cases._run(actor, "approval.decide", "approval.decide", approval_id, operation, to_view=None,
                                target_type="approval")

    def expire_pending(self) -> int:
        """Mark pending requests past their expiry as expired. Returns how many."""
        with self.database.write() as session:
            now = self.clock()
            repo = CaseRepository(session)
            rows = session.execute(
                select(ApprovalRequest).where(ApprovalRequest.status == PENDING, ApprovalRequest.expires_at <= now)
                .order_by(ApprovalRequest.id)
            ).scalars().all()
            for row in rows:
                row.status = EXPIRED
                repo.add_event(row.case_id, "approval_expired", WORKFLOW.audit_name, {"approval_request_id": row.id}, now)
                AuditWriter(session).append(
                    actor=WORKFLOW.audit_name, actor_role=WORKFLOW.role, action="approval.expire", target_type="approval",
                    target_id=row.id, detail={"case_id": row.case_id, "action": row.action_name}, at=now,
                )
            return len(rows)
