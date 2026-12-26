"""Workflow engine (task 24.1; Requirements 15.1-15.6, 17.1, 17.2).

Runs as its own step (``python -m socmation.workflow.workflow_cli``), after
the case engine. It processes unprocessed ``domain_events`` in id order, each
once, in batches of ``workflow.batch_size`` (one write transaction per batch):

1. **Notifications** (Requirement 17): ``case.created`` notifies active L1 and
   Lead users; ``case.escalated`` notifies Leads and the assignee;
   ``approval.requested`` notifies Leads. These are in-app records, not
   playbook actions, so the kill switch does not stop them.
2. **Playbooks**: every enabled playbook whose trigger equals the event type and
   whose conditions hold (case active, priority at or above ``min_priority``,
   any of ``rule_groups_any`` among the case's alert rule groups) runs its
   actions in their configured order (Requirement 15.1).

Per action an ``action_runs`` row records inputs, outputs, status and the actor
``system`` (15.5). The idempotency key is SHA-256 of (playbook, event,
position) and is unique, and a playbook runs at most once per event
(``UNIQUE(playbook_id, domain_event_id)``), so nothing runs twice (15.6).

* Risk Class A/B actions execute automatically; Risk Class D actions only create
  an Approval Request (status ``approval_requested``) (15.2, 15.3). A database
  CHECK forbids a Class D run with status ``executed``.
* Kill switch on: every action is recorded ``skipped_kill_switch`` and the
  playbook run ``halted``; nothing executes (15.4).
* A failing action is recorded ``failed`` (its writes are rolled back to a
  savepoint) and the remaining actions ``not_run``.

The engine has no case lifecycle authority: it never transitions, assigns,
resolves or closes a case and never changes its priority.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select

from socmation.audit.writer import AuditWriter
from socmation.auth.principal import WORKFLOW
from socmation.cases.lifecycle import ACTIVE, priority_rank
from socmation.cases.tasks import case_rule_groups
from socmation.config.settings import NotificationsConfig, Playbook, WorkflowConfig
from socmation.persistence.database import Database
from socmation.persistence.models import ActionRun, ApprovalRequest, Case, DomainEvent, PlaybookRun
from socmation.persistence.repositories import CaseRepository
from socmation.persistence.types import utc_now
from socmation.workflow import events
from socmation.workflow.actions import HANDLERS, ActionContext
from socmation.workflow.catalog import ACTION_RISK_CLASSES
from socmation.workflow.notifications import DeliveryChannel, InAppChannel, Notifier, active_users_with_roles

logger = logging.getLogger(__name__)

EXECUTED, APPROVAL_REQUESTED, SKIPPED, FAILED, NOT_RUN = (
    "executed", "approval_requested", "skipped_kill_switch", "failed", "not_run",
)


def idempotency_key(playbook_id: str, event_id: int, position: int) -> str:
    return hashlib.sha256(f"{playbook_id}|{event_id}|{position}".encode()).hexdigest()


def playbook_matches(playbook: Playbook, event: DomainEvent, case: Case | None, groups: set[str]) -> bool:
    if not playbook.enabled or playbook.trigger != event.event_type or case is None or case.status not in ACTIVE:
        return False
    if playbook.min_priority is not None and priority_rank(case.priority) > priority_rank(playbook.min_priority):
        return False
    if playbook.rule_groups_any and not groups.intersection(playbook.rule_groups_any):
        return False
    return True


@dataclass
class WorkflowSummary:
    events: int = 0
    playbook_runs: int = 0
    executed: int = 0
    approvals_requested: int = 0
    skipped_kill_switch: int = 0
    failed: int = 0
    not_run: int = 0
    notifications: int = 0
    notifications_suppressed: int = 0
    batches: int = 0


class WorkflowEngine:
    def __init__(
        self, database: Database, *, workflow: WorkflowConfig = WorkflowConfig(),
        notifications: NotificationsConfig = NotificationsConfig(), channel: DeliveryChannel | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.database = database
        self.workflow = workflow
        self.notifications = notifications
        self.channel = channel or InAppChannel()
        self.clock = clock

    def process_pending(self) -> WorkflowSummary:
        summary = WorkflowSummary()
        while True:
            with self.database.write() as session:
                pending = session.execute(
                    select(DomainEvent).where(DomainEvent.processed_at.is_(None)).order_by(DomainEvent.id)
                    .limit(self.workflow.batch_size)
                ).scalars().all()
                if not pending:
                    break
                now = self.clock()
                notifier = Notifier(session, self.notifications, self.channel, now)
                for event in pending:
                    self._process(session, event, notifier, now, summary)
                    event.processed_at = now
                summary.notifications += notifier.created
                summary.notifications_suppressed += notifier.suppressed
            summary.batches += 1
        logger.info("Workflow: %d events, %d playbook runs, %d actions executed, %d approvals requested, kill switch %s",
                    summary.events, summary.playbook_runs, summary.executed, summary.approvals_requested,
                    "on" if self.workflow.kill_switch else "off")
        return summary

    # ------------------------------------------------------------------ per event

    def _process(self, session, event: DomainEvent, notifier: Notifier, now: datetime, summary: WorkflowSummary) -> None:
        summary.events += 1
        case = session.get(Case, event.case_id) if event.case_id is not None else None
        self._notify(session, event, case, notifier)
        if case is None:
            return
        groups = case_rule_groups(session, case.id)
        repo = CaseRepository(session)
        for playbook in self.workflow.playbooks:
            if not playbook_matches(playbook, event, case, groups):
                continue
            already = session.scalar(select(PlaybookRun.id).where(
                PlaybookRun.playbook_id == playbook.id, PlaybookRun.domain_event_id == event.id))
            if already is not None:
                continue
            self._run_playbook(session, repo, playbook, event, case, notifier, now, summary)

    def _notify(self, session, event: DomainEvent, case: Case | None, notifier: Notifier) -> None:
        if case is None:
            return
        payload = json.loads(event.payload_json)
        base = f"event:{event.id}"
        if event.event_type == events.CASE_CREATED:
            notifier.notify(active_users_with_roles(session, ["l1", "lead"]), notification_type=events.CASE_CREATED,
                            case_id=case.id, subject=f"New case {case.id} ({case.priority})", body=case.title, dedup_base=base)
        elif event.event_type == events.CASE_ESCALATED:
            recipients = active_users_with_roles(session, ["lead"])
            if case.assignee_id is not None:
                recipients.append(case.assignee_id)
            notifier.notify(recipients, notification_type=events.CASE_ESCALATED, case_id=case.id,
                            subject=f"Case {case.id} escalated to {payload.get('target')}", body=case.title, dedup_base=base)
        elif event.event_type == events.APPROVAL_REQUESTED:
            approval = session.get(ApprovalRequest, payload["approval_request_id"])
            notifier.notify(active_users_with_roles(session, ["lead"]), notification_type=events.APPROVAL_REQUESTED,
                            case_id=case.id, approval_request_id=approval.id,
                            subject=f"Approval needed: {approval.action_name} on case {case.id}",
                            body=approval.justification, dedup_base=base)

    def _run_playbook(self, session, repo, playbook: Playbook, event: DomainEvent, case: Case, notifier: Notifier,
                      now: datetime, summary: WorkflowSummary) -> None:
        kill = self.workflow.kill_switch
        results = []
        failed = False
        for position, step in enumerate(playbook.actions):
            risk = ACTION_RISK_CLASSES[step.action]
            key = idempotency_key(playbook.id, event.id, position)
            inputs = {"params": step.params, "event_id": event.id, "event_type": event.event_type, "case_id": case.id}
            outputs, error = None, None
            if kill:
                status = SKIPPED
            elif failed:
                status = NOT_RUN
            else:
                context = ActionContext(session=session, repo=repo, case=case, event=event, playbook_id=playbook.id,
                                        position=position, idempotency_key=key, params=dict(step.params), now=now,
                                        notifier=notifier, approval_expiry_hours=self.workflow.approval_expiry_hours)
                try:
                    with session.begin_nested():
                        outputs = HANDLERS[step.action](context)
                    status = APPROVAL_REQUESTED if risk == "D" else EXECUTED
                except Exception as exc:  # recorded on the action run; later actions do not run
                    failed, status, error = True, FAILED, f"{type(exc).__name__}: {exc}"[:500]
            results.append((position, step.action, risk, key, status, inputs, outputs, error))

        run_status = "halted" if kill else "failed" if failed else "completed"
        run = PlaybookRun(playbook_id=playbook.id, domain_event_id=event.id, case_id=case.id, status=run_status,
                          started_at=now, finished_at=now)
        session.add(run)
        session.flush()
        for position, name, risk, key, status, inputs, outputs, error in results:
            action_run = ActionRun(
                playbook_run_id=run.id, position=position, action_name=name, risk_class=risk, idempotency_key=key,
                status=status, inputs_json=json.dumps(inputs, sort_keys=True),
                outputs_json=json.dumps(outputs, sort_keys=True) if outputs is not None else None, error=error,
                actor="system", created_at=now,
            )
            session.add(action_run)
            session.flush()
            if outputs and "approval_request_id" in outputs:
                session.get(ApprovalRequest, outputs["approval_request_id"]).action_run_id = action_run.id
            summary.executed += status == EXECUTED
            summary.approvals_requested += status == APPROVAL_REQUESTED
            summary.skipped_kill_switch += status == SKIPPED
            summary.failed += status == FAILED
            summary.not_run += status == NOT_RUN
        summary.playbook_runs += 1
        detail = {"playbook": playbook.id, "event_id": event.id, "status": run_status,
                  "actions": [{"action": r[1], "status": r[4]} for r in results]}
        repo.add_event(case.id, "playbook_run", WORKFLOW.audit_name, detail, now)
        AuditWriter(session).append(actor=WORKFLOW.audit_name, actor_role=WORKFLOW.role, action="workflow.playbook_run",
                                    target_type="case", target_id=case.id, detail=detail, at=now)
