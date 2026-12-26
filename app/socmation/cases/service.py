"""Case Service Layer (tasks 17.1, 18.1, 20.1; Requirements 11, 12, 18.4, 19).

Every case write by an analyst or by the case engine goes through this class.
Each operation, in one atomic write transaction:

1. checks the principal's role (independently of any UI);
2. checks optimistic concurrency (``expected_version``) when given;
3. checks lifecycle guards (``cases.lifecycle``);
4. applies the change, appends history (``case_transitions`` / ``case_events``)
   and an audit event, and increments the case ``version``.

A refused operation changes nothing. Its refusal is audited in a separate
transaction (outcome ``denied`` for role failures, ``rejected`` for guards and
conflicts) and the error is raised.

Cases, alerts, duplicates and correlation groups stay distinct: a case links
alerts (``case_alerts``) and groups (``case_groups``) but never changes them.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.exc import IntegrityError

from socmation.audit.writer import AuditWriter
from socmation.auth.principal import AuthorizationError, Principal
from socmation.cases.lifecycle import (
    ACTIVE,
    CLOSED,
    NEW,
    OPEN,
    PRIORITIES,
    TransitionRejected,
    TransitionRequest,
    check_transition,
    priority_rank,
)
from socmation.cases.evidence import ANALYST_EVIDENCE_TYPES, add_evidence, alert_evidence
from socmation.cases.tasks import CANCELLED, DONE, IN_PROGRESS, generate_checklist, incomplete_required_tasks, new_task
from socmation.config.settings import ChecklistTemplate
from socmation.persistence.database import Database
from socmation.persistence.models import Alert, Case, CaseTask, CaseTransition, User
from socmation.persistence.repositories import CaseRepository
from socmation.persistence.types import utc_now
from socmation.workflow.events import CASE_ALERT_ATTACHED, CASE_CREATED, CASE_ESCALATED, emit


class CaseError(ValueError):
    """An operation is refused for a reason other than the lifecycle rules (conflict, missing data)."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class ConcurrentModification(CaseError):
    def __init__(self, case_id: int, expected: int, actual: int) -> None:
        super().__init__("version_conflict", f"case {case_id} was changed (version {actual}, expected {expected})")


@dataclass(frozen=True)
class CaseView:
    id: int
    status: str
    priority: str
    version: int


def _view(case: Case) -> CaseView:
    return CaseView(case.id, case.status, case.priority, case.version)


@dataclass(frozen=True)
class RecordView:
    """Identifier of a non-case record written by an operation (evidence, task, approval)."""

    id: int
    case_id: int
    status: str | None = None


class CaseService:
    def __init__(
        self, database: Database, *, clock: Callable[[], datetime] = utc_now,
        checklists: Sequence[ChecklistTemplate] = (),
    ) -> None:
        self.database = database
        self.clock = clock
        self.checklists = tuple(checklists)

    # ------------------------------------------------------------------ public operations

    def create_case(
        self,
        actor: Principal,
        *,
        title: str,
        priority: str,
        reason: str,
        alert_uids: tuple[str, ...] = (),
        correlation_key: str | None = None,
    ) -> CaseView:
        """Create a case manually (origin ``manual``)."""

        def operation(session, repo, now):
            if not title.strip():
                raise CaseError("title_required", "a case title is required")
            if priority not in PRIORITIES:
                raise CaseError("invalid_priority", f"priority must be one of {list(PRIORITIES)}")
            case = self.open_case(
                session, repo, actor, title=title, priority=priority, correlation_key=correlation_key,
                origin="manual", reason=reason, now=now,
            )
            for uid in alert_uids:
                self.attach(session, repo, actor, case, uid, reason="attached at case creation", now=now)
            generate_checklist(session, repo, case, self.checklists, actor=actor.audit_name, at=now)
            return case

        return self._run(actor, "case.create", "case.create", None, operation)

    # ------------------------------------------------------------------ evidence and tasks (M5)

    def add_evidence(
        self, actor: Principal, case_id: int, evidence_type: str, content_ref: str, content: dict, *, reason: str
    ) -> RecordView:
        """Analyst evidence: a note, a file reference or an external reference (never fetched)."""

        def operation(session, repo, now):
            actor.require("evidence.add")
            case = self._load(repo, case_id, None)
            if evidence_type not in ANALYST_EVIDENCE_TYPES:
                raise CaseError("invalid_evidence_type", f"analysts may add {list(ANALYST_EVIDENCE_TYPES)}")
            if not content_ref.strip():
                raise CaseError("reference_required", "an evidence reference is required")
            row = add_evidence(session, case.id, evidence_type, content_ref.strip(), content, source="analyst",
                               created_by=actor.audit_name, at=now)
            self._touch(case, now)
            repo.add_event(case.id, "evidence_added", actor.audit_name,
                           {"evidence_id": row.id, "type": evidence_type, "reason": reason}, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="evidence.add", target_type="case",
                target_id=case.id, detail={"evidence_id": row.id, "type": evidence_type, "sha256": row.content_sha256}, at=now,
            )
            return RecordView(row.id, case.id)

        return self._run(actor, "evidence.add", "evidence.add", case_id, operation, to_view=None)

    def create_task(
        self, actor: Principal, case_id: int, title: str, *, required: bool = False, description: str | None = None,
        assignee_id: int | None = None,
    ) -> RecordView:
        def operation(session, repo, now):
            case = self._load(repo, case_id, None)
            if case.status not in ACTIVE:
                raise CaseError("case_not_active", f"case {case_id} is {case.status}")
            if not title.strip():
                raise CaseError("title_required", "a task title is required")
            task = new_task(case.id, title.strip(), required=required, origin="analyst", created_by=actor.audit_name,
                            at=now, description=description)
            session.add(task)
            session.flush()
            if assignee_id is not None:
                self._assign_task(session, actor, task, assignee_id)
            repo.add_event(case.id, "task_created", actor.audit_name,
                           {"task_id": task.id, "title": task.title, "required": required}, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="task.create", target_type="case",
                target_id=case.id, detail={"task_id": task.id, "required": required}, at=now,
            )
            return RecordView(task.id, case.id, task.status)

        return self._run(actor, "task.manage", "task.create", case_id, operation, to_view=None)

    def update_task(
        self, actor: Principal, task_id: int, *, status: str | None = None, assignee_id: int | None = None,
        reason: str = "", expected_version: int | None = None,
    ) -> RecordView:
        """Start, complete or cancel a task, or (re)assign it. Completion records actor and time (Req 14.2)."""

        def operation(session, repo, now):
            task = session.get(CaseTask, task_id)
            if task is None:
                raise CaseError("unknown_task", f"task {task_id} does not exist")
            if expected_version is not None and task.version != expected_version:
                raise CaseError("version_conflict", f"task {task_id} was changed (version {task.version})")
            case = self._load(repo, task.case_id, None)
            if case.status not in ACTIVE:
                raise CaseError("case_not_active", f"case {case.id} is {case.status}")
            if task.status in (DONE, CANCELLED):
                raise CaseError("task_closed", f"task {task_id} is already {task.status}")
            detail: dict = {"task_id": task.id}
            if assignee_id is not None:
                detail["assignee_id"] = assignee_id
                self._assign_task(session, actor, task, assignee_id)
            if status is not None:
                if status not in (IN_PROGRESS, DONE, CANCELLED):
                    raise CaseError("invalid_task_status", "status must be in_progress, done or cancelled")
                if status == CANCELLED:
                    if not reason.strip():
                        raise CaseError("reason_required", "cancelling a task requires a reason")
                    if task.required or task.origin == "approval":
                        actor.require("task.cancel_required")
                    task.cancel_reason = reason.strip()
                if status == DONE:
                    task.completed_by, task.completed_at = actor.audit_name, now
                task.status = status
                detail.update({"status": status, "reason": reason})
            task.updated_at, task.version = now, task.version + 1
            self._touch(case, now)
            repo.add_event(case.id, "task_updated", actor.audit_name, detail, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="task.update", target_type="case",
                target_id=case.id, detail=detail, at=now,
            )
            return RecordView(task.id, case.id, task.status)

        return self._run(actor, "task.manage", "task.update", task_id, operation, to_view=None, target_type="task")

    @staticmethod
    def _assign_task(session, actor: Principal, task: CaseTask, assignee_id: int) -> None:
        actor.require("case.assign_self" if assignee_id == actor.user_id else "case.assign_other")
        user = session.get(User, assignee_id)
        if user is None or not user.is_active:
            raise CaseError("invalid_assignee", f"user {assignee_id} does not exist or is disabled")
        task.assignee_id = assignee_id

    def transition(
        self,
        actor: Principal,
        case_id: int,
        to_status: str,
        *,
        reason: str,
        disposition: str | None = None,
        summary: str | None = None,
        escalation_target: str | None = None,
        expected_version: int | None = None,
    ) -> CaseView:
        def operation(session, repo, now):
            case = self._load(repo, case_id, expected_version)
            if to_status == CLOSED and case.status == NEW:
                raise TransitionRejected("use_merge", "a New case is closed only by merging it into another case")
            self.apply_transition(
                session, repo, actor, case, to_status, reason=reason, now=now, disposition=disposition,
                summary=summary, escalation_target=escalation_target,
            )
            return case

        return self._run(actor, "case.transition", "case.transition", case_id, operation, {"to_status": to_status})

    def assign(
        self, actor: Principal, case_id: int, assignee_id: int | None, *, reason: str, expected_version: int | None = None
    ) -> CaseView:
        """Assign (or unassign) a case. L1 may only assign to themselves. Assigning a New case opens it."""
        operation_name = "case.assign_self" if assignee_id is not None and assignee_id == actor.user_id else "case.assign_other"

        def operation(session, repo, now):
            case = self._load(repo, case_id, expected_version)
            if case.status not in ACTIVE:
                raise CaseError("case_not_active", f"case {case_id} is {case.status}; only active cases can be assigned")
            if assignee_id is not None:
                user = session.get(User, assignee_id)
                if user is None or not user.is_active:
                    raise CaseError("invalid_assignee", f"user {assignee_id} does not exist or is disabled")
            previous = case.assignee_id
            case.assignee_id = assignee_id
            repo.add_event(case.id, "assigned", actor.audit_name, {"from": previous, "to": assignee_id, "reason": reason}, now)
            if case.status == NEW and assignee_id is not None:
                self.apply_transition(session, repo, actor, case, OPEN, reason=f"assigned: {reason}", now=now)
            else:
                self._touch(case, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="case.assign", target_type="case", target_id=case.id,
                detail={"from": previous, "to": assignee_id, "reason": reason}, at=now,
            )
            return case

        return self._run(actor, operation_name, "case.assign", case_id, operation, {"assignee_id": assignee_id})

    def set_priority(
        self, actor: Principal, case_id: int, priority: str, *, reason: str, expected_version: int | None = None
    ) -> CaseView:
        """Change priority manually. Lowering it needs the lead or admin role and a reason."""

        def operation(session, repo, now):
            case = self._load(repo, case_id, expected_version)
            if priority not in PRIORITIES:
                raise CaseError("invalid_priority", f"priority must be one of {list(PRIORITIES)}")
            if case.status not in ACTIVE:
                raise CaseError("case_not_active", f"case {case_id} is {case.status}")
            if not reason.strip():
                raise CaseError("reason_required", "a reason is required to change priority")
            lowering = priority_rank(priority) > priority_rank(case.priority)
            if lowering:
                actor.require("case.lower_priority")
            previous = case.priority
            case.priority = priority
            self._touch(case, now)
            repo.add_event(case.id, "priority_changed", actor.audit_name, {"from": previous, "to": priority, "reason": reason}, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="case.set_priority", target_type="case",
                target_id=case.id, detail={"from": previous, "to": priority, "reason": reason}, at=now,
            )
            return case

        return self._run(actor, "case.set_priority", "case.set_priority", case_id, operation, {"priority": priority})

    def attach_alert(
        self, actor: Principal, case_id: int, alert_uid: str, *, reason: str, expected_version: int | None = None
    ) -> CaseView:
        def operation(session, repo, now):
            case = self._load(repo, case_id, expected_version)
            self.attach(session, repo, actor, case, alert_uid, reason=reason, now=now)
            return case

        return self._run(actor, "case.attach_alert", "case.attach_alert", case_id, operation, {"alert_uid": alert_uid})

    def merge(self, actor: Principal, source_case_id: int, target_case_id: int, *, reason: str) -> CaseView:
        """Merge a New case into another active case: alerts move, the source closes as a duplicate."""

        def operation(session, repo, now):
            if source_case_id == target_case_id:
                raise CaseError("same_case", "a case cannot be merged into itself")
            source = self._load(repo, source_case_id, None)
            target = self._load(repo, target_case_id, None)
            if target.status not in ACTIVE:
                raise CaseError("target_not_active", f"target case {target.id} is {target.status}")
            source.merged_into_case_id = target.id
            self.apply_transition(
                session, repo, actor, source, CLOSED, reason=reason, now=now, disposition="duplicate",
                summary=f"merged into case {target.id}", merged_into_case_id=target.id,
            )
            moved = repo.move_alerts(source.id, target.id)
            for group_id in repo.groups_of(source.id):
                repo.link_group(target.id, group_id, at=now)
            target.alert_count += len(moved)
            if moved:
                target.last_alert_at = max(filter(None, [target.last_alert_at, source.last_alert_at]), default=None)
            if priority_rank(source.priority) < priority_rank(target.priority):
                repo.add_event(target.id, "priority_raised", actor.audit_name, {"from": target.priority, "to": source.priority, "reason": "merge"}, now)
                target.priority = source.priority
            source.alert_count = 0
            self._touch(target, now)
            repo.add_event(target.id, "merged_in", actor.audit_name, {"from_case": source.id, "alerts": moved, "reason": reason}, now)
            repo.add_event(source.id, "merged_out", actor.audit_name, {"into_case": target.id, "alerts": moved, "reason": reason}, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="case.merge", target_type="case", target_id=target.id,
                detail={"source_case": source.id, "moved_alerts": len(moved), "reason": reason}, at=now,
            )
            return target

        return self._run(actor, "case.merge", "case.merge", target_case_id, operation, {"source_case": source_case_id})

    # ------------------------------------------------------------------ building blocks (shared with the engine)

    def open_case(
        self, session, repo: CaseRepository, actor: Principal, *, title: str, priority: str,
        correlation_key: str | None, origin: str, reason: str, now: datetime,
    ) -> Case:
        actor.require("case.create")
        previous = None
        if correlation_key is not None:
            active = repo.active_for_key(correlation_key)
            if active is not None:
                raise CaseError("active_case_exists", f"case {active.id} is already active for this correlation key")
            previous = repo.latest_inactive_for_key(correlation_key)
        case = repo.add(Case(
            title=title.strip(), status=NEW, priority=priority, correlation_key=correlation_key, origin=origin,
            previous_case_id=previous.id if previous else None, alert_count=0, created_by=actor.audit_name,
            created_at=now, updated_at=now, version=1,
        ))
        repo.add_transition(CaseTransition(
            case_id=case.id, from_status=None, to_status=NEW, actor=actor.audit_name, reason=reason,
            detail_json=json.dumps({"origin": origin, "previous_case_id": case.previous_case_id}), created_at=now,
        ))
        repo.add_event(case.id, "created", actor.audit_name, {
            "origin": origin, "priority": priority, "correlation_key": correlation_key,
            "previous_case_id": case.previous_case_id, "reason": reason,
        }, now)
        AuditWriter(session).append(
            actor=actor.audit_name, actor_role=actor.role, action="case.create", target_type="case", target_id=case.id,
            detail={"origin": origin, "priority": priority, "previous_case_id": case.previous_case_id}, at=now,
        )
        emit(session, CASE_CREATED, case.id, {"origin": origin, "priority": priority}, now)
        return case

    def attach(self, session, repo: CaseRepository, actor: Principal, case: Case, alert_uid: str, *, reason: str, now: datetime) -> None:
        actor.require("case.attach_alert")
        if case.status not in ACTIVE:
            raise CaseError("case_not_active", f"case {case.id} is {case.status}; alerts attach only to active cases")
        alert = session.get(Alert, alert_uid)
        if alert is None:
            raise CaseError("unknown_alert", f"alert {alert_uid} does not exist")
        existing = repo.case_of_alert(alert_uid)
        if existing is not None:
            raise CaseError("alert_already_in_case", f"alert {alert_uid} already belongs to case {existing}")
        repo.attach(case.id, alert_uid, at=now, by=actor.audit_name, reason=reason)
        if alert.group_id is not None:
            repo.link_group(case.id, alert.group_id, at=now)
        case.alert_count += 1
        moment = alert.event_timestamp or alert.ingested_at
        case.last_alert_at = moment if case.last_alert_at is None else max(case.last_alert_at, moment)
        self._touch(case, now)
        repo.add_event(case.id, "alert_attached", actor.audit_name, {"alert_uid": alert_uid, "reason": reason}, now)
        alert_evidence(session, case.id, alert, created_by=actor.audit_name, at=now)
        AuditWriter(session).append(
            actor=actor.audit_name, actor_role=actor.role, action="case.attach_alert", target_type="case",
            target_id=case.id, detail={"alert_uid": alert_uid, "reason": reason}, at=now,
        )
        emit(session, CASE_ALERT_ATTACHED, case.id, {"alert_uid": alert_uid}, now)

    def raise_priority(self, repo: CaseRepository, actor: Principal, case: Case, priority: str, *, reason: str, now: datetime) -> bool:
        """Raise the case priority if ``priority`` is higher. Never lowers it (Requirement 11.3)."""
        if priority_rank(priority) >= priority_rank(case.priority):
            return False
        previous = case.priority
        case.priority = priority
        self._touch(case, now)
        repo.add_event(case.id, "priority_raised", actor.audit_name, {"from": previous, "to": priority, "reason": reason}, now)
        return True

    def apply_transition(
        self, session, repo: CaseRepository, actor: Principal, case: Case, to_status: str, *, reason: str,
        now: datetime, disposition: str | None = None, summary: str | None = None,
        escalation_target: str | None = None, merged_into_case_id: int | None = None,
    ) -> None:
        actor.require("case.transition")
        check_transition(TransitionRequest(
            from_status=case.status, to_status=to_status, actor_role=actor.role, reason=reason,
            disposition=disposition, summary=summary, escalation_target=escalation_target,
            merged_into_case_id=merged_into_case_id,
        ))
        if to_status == "resolved":
            pending = incomplete_required_tasks(session, case.id)
            if pending:
                raise TransitionRejected(
                    "required_tasks_incomplete",
                    f"required tasks {[t.id for t in pending]} are not done or cancelled",
                )
        if (case.status, to_status) == ("resolved", "investigating") and case.correlation_key is not None:
            other = repo.active_for_key(case.correlation_key)
            if other is not None and other.id != case.id:
                raise CaseError(
                    "active_case_exists",
                    f"case {other.id} is now active for this correlation key; merge into it instead of reopening",
                )
        previous = case.status
        case.status = to_status
        if to_status in ("resolved", "closed"):
            case.disposition = disposition if disposition is not None else case.disposition
            case.summary = summary if summary is not None else case.summary
        if to_status == "investigating" and previous == "resolved":
            case.disposition, case.summary = None, None  # reopened: the earlier decision no longer stands
        if to_status == "escalated":
            case.escalation_target = escalation_target.strip()
        self._touch(case, now)
        detail = {k: v for k, v in {
            "disposition": disposition, "summary": summary, "escalation_target": escalation_target,
            "merged_into_case_id": merged_into_case_id,
        }.items() if v is not None}
        repo.add_transition(CaseTransition(
            case_id=case.id, from_status=previous, to_status=to_status, actor=actor.audit_name, reason=reason,
            detail_json=json.dumps(detail, sort_keys=True) if detail else None, created_at=now,
        ))
        AuditWriter(session).append(
            actor=actor.audit_name, actor_role=actor.role, action="case.transition", target_type="case", target_id=case.id,
            detail={"from": previous, "to": to_status, "reason": reason, **detail}, at=now,
        )
        if to_status == "escalated":
            emit(session, CASE_ESCALATED, case.id, {"target": case.escalation_target, "by": actor.audit_name}, now)

    # ------------------------------------------------------------------ internals

    @staticmethod
    def _touch(case: Case, now: datetime) -> None:
        case.updated_at = now
        case.version += 1

    @staticmethod
    def _load(repo: CaseRepository, case_id: int, expected_version: int | None) -> Case:
        case = repo.get(case_id)
        if case is None:
            raise CaseError("unknown_case", f"case {case_id} does not exist")
        if expected_version is not None and case.version != expected_version:
            raise ConcurrentModification(case_id, expected_version, case.version)
        return case

    def _run(self, actor: Principal, operation: str, action: str, target_id, body, detail: dict | None = None,
             to_view=_view, target_type: str = "case"):
        now = self.clock()
        try:
            actor.require(operation)
            with self.database.write() as session:
                result = body(session, CaseRepository(session), now)
                view = to_view(result) if to_view is not None else result
            return view
        except AuthorizationError as error:
            self._audit_refusal(actor, action, target_id, "denied", {"error": str(error), **(detail or {})}, target_type)
            raise
        except (TransitionRejected, CaseError) as error:
            self._audit_refusal(
                actor, action, target_id, "rejected", {"code": error.code, "error": str(error), **(detail or {})}, target_type
            )
            raise
        except IntegrityError as error:
            if "uq_cases_one_active_per_key" in str(error) or "cases.correlation_key" in str(error):
                conflict = CaseError("active_case_exists", "another active case exists for this correlation key")
                self._audit_refusal(actor, action, target_id, "rejected", {"code": conflict.code, **(detail or {})})
                raise conflict from error
            raise

    def _audit_refusal(self, actor: Principal, action: str, target_id, outcome: str, detail: dict,
                       target_type: str = "case") -> None:
        with self.database.write() as session:
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action=action, target_type=target_type,
                target_id=target_id, outcome=outcome, detail=detail, at=self.clock(),
            )
