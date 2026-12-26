"""Automatic case engine (task 19.1; Requirements 11.1-11.5, 12.4).

Runs after M2 assessment and M3 correlation, as a separate step
(``python -m socmation.cases.cases_cli``). For each alert not yet evaluated
(processed once, in reference-time order), using its latest assessment:

* **Duplicate alert**: not attached itself; it is represented by its original.
* **Already in a case** (attached manually or by an earlier group attachment):
  recorded, nothing changes.
* **Active case for the alert's correlation key**: the alert is attached as
  related evidence; the case priority is raised if the alert's priority is
  higher, never lowered.
* **No active case, alert qualifies** (assessment priority at or above
  ``cases.create_min_priority``, default P2): a New case is created with the
  alert's priority, linked to the latest Resolved/Closed case for the same key,
  and the group's other unattached non-duplicate alerts are attached.
* **Otherwise**: not qualifying; no case.

A correlation group therefore never becomes a case by itself: a case needs a
qualifying alert, and its creation is an automated triage step, not a
confirmed incident. Automation only creates cases (status New); it never
assigns, resolves or closes them.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from socmation.auth.principal import SYSTEM
from socmation.cases.lifecycle import priority_rank
from socmation.cases.service import CaseService
from socmation.cases.tasks import generate_checklist
from socmation.config.settings import ChecklistTemplate
from socmation.persistence.database import Database
from socmation.persistence.models import AlertGroup, CaseEvaluation
from socmation.persistence.repositories import CaseRepository
from socmation.persistence.types import utc_now

logger = logging.getLogger(__name__)


@dataclass
class EngineSummary:
    evaluated: int = 0
    cases_created: int = 0
    attached: int = 0
    group_members_attached: int = 0
    already_attached: int = 0
    duplicates: int = 0
    not_qualifying: int = 0
    priority_raised: int = 0
    batches: int = 0


class CaseEngine:
    def __init__(
        self,
        database: Database,
        *,
        create_min_priority: str = "P2",
        batch_size: int = 200,
        clock: Callable[[], datetime] = utc_now,
        checklists: Sequence[ChecklistTemplate] = (),
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        self.database = database
        self.create_min_priority = create_min_priority
        self.batch_size = batch_size
        self.clock = clock
        self.cases = CaseService(database, clock=clock, checklists=checklists)

    def evaluate_pending(self) -> EngineSummary:
        summary = EngineSummary()
        while True:
            with self.database.write() as session:
                repo = CaseRepository(session)
                pending = repo.pending_evaluation(self.batch_size)
                if not pending:
                    break
                now = self.clock()
                for alert, processing in pending:
                    self._evaluate(session, repo, alert, processing, now, summary)
            summary.batches += 1
        logger.info(
            "Case engine: %d evaluated, %d cases created, %d alerts attached, %d not qualifying",
            summary.evaluated, summary.cases_created, summary.attached + summary.group_members_attached, summary.not_qualifying,
        )
        return summary

    def _evaluate(self, session, repo: CaseRepository, alert, processing, now: datetime, summary: EngineSummary) -> None:
        summary.evaluated += 1
        assessment = repo.latest_assessment(alert.alert_uid)

        def record(outcome: str, case_id: int | None, reason: str) -> None:
            repo.add_evaluation(CaseEvaluation(
                alert_uid=alert.alert_uid, evaluated_at=now, assessment_id=assessment.id, outcome=outcome,
                case_id=case_id, reason=reason,
            ))

        if alert.is_duplicate_of is not None:
            summary.duplicates += 1
            record("duplicate_alert", repo.case_of_alert(alert.is_duplicate_of),
                   f"duplicate of alert {alert.is_duplicate_of}; represented by its original")
            return
        existing = repo.case_of_alert(alert.alert_uid)
        if existing is not None:
            summary.already_attached += 1
            record("already_attached", existing, "alert was already attached to this case")
            return

        group = session.get(AlertGroup, alert.group_id) if alert.group_id is not None else None
        key = group.correlation_key if group is not None else None
        qualifies = priority_rank(assessment.priority) <= priority_rank(self.create_min_priority)

        active = repo.active_for_key(key) if key is not None else None
        if active is not None:
            self.cases.attach(session, repo, SYSTEM, active, alert.alert_uid,
                              reason=f"same correlation key as active case; assessment {assessment.priority}", now=now)
            if self.cases.raise_priority(repo, SYSTEM, active, assessment.priority,
                                         reason=f"attached alert {alert.alert_uid} has priority {assessment.priority}", now=now):
                summary.priority_raised += 1
            summary.attached += 1
            record("attached", active.id, f"same correlation key as active case {active.id}")
            return

        if not qualifies:
            summary.not_qualifying += 1
            record("not_qualifying", None,
                   f"assessment priority {assessment.priority} is below the case threshold {self.create_min_priority}")
            return

        title = f"{alert.rule_description or 'Alert'} (rule {alert.rule_id or 'unknown'})"
        if key is not None:
            title += f" - {key}"
        case = self.cases.open_case(
            session, repo, SYSTEM, title=title, priority=assessment.priority, correlation_key=key,
            origin="automatic", now=now,
            reason=f"alert {alert.alert_uid} assessed {assessment.priority} (threshold {self.create_min_priority})",
        )
        self.cases.attach(session, repo, SYSTEM, case, alert.alert_uid, reason="qualifying alert", now=now)
        if group is not None and key is not None:
            for member in repo.unattached_group_members(group.id):
                self.cases.attach(session, repo, SYSTEM, case, member.alert_uid,
                                  reason=f"member of correlation group {group.id}", now=now)
                summary.group_members_attached += 1
        generate_checklist(session, repo, case, self.cases.checklists, actor=SYSTEM.audit_name, at=now)
        summary.cases_created += 1
        record("created_case", case.id, f"qualifying alert ({assessment.priority}); no active case for its key")
