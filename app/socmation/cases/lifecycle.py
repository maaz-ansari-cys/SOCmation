"""Case lifecycle state machine (Requirements 12.1-12.6, task 20.1). Pure rules, no database.

Permitted transitions (design F.3) and who may perform them:

=================  =================  =====================================  ==============================
from               to                 meaning                                allowed actors
=================  =================  =====================================  ==============================
(creation)         new                case created                           system, l1, lead, admin
new                open               assigned or acknowledged               system*, l1, lead, admin
open               investigating      analyst starts work                    l1, lead, admin
investigating      escalated          escalation (reason + target)           l1, lead, admin
escalated          investigating      returned by L2                         lead, admin
investigating      resolved           disposition + summary                  l1, lead, admin
escalated          resolved           L2 resolves                            lead, admin
resolved           investigating      reopen (reason)                        l1, lead, admin
resolved           closed             lead review                            lead, admin
new                closed             merged into another case (duplicate)   lead, admin
=================  =================  =====================================  ==============================

\\* Automation may only create cases and move New to Open (Requirement 12.4); it
can never resolve or close a case. Admin has every Lead permission.
"""

from __future__ import annotations

from dataclasses import dataclass

NEW, OPEN, INVESTIGATING, ESCALATED, RESOLVED, CLOSED = "new", "open", "investigating", "escalated", "resolved", "closed"
STATUSES = (NEW, OPEN, INVESTIGATING, ESCALATED, RESOLVED, CLOSED)
ACTIVE = frozenset({NEW, OPEN, INVESTIGATING, ESCALATED})
SYSTEM = "system"
ANALYST_ROLES = frozenset({"l1", "lead", "admin"})
LEAD_ROLES = frozenset({"lead", "admin"})
PRIORITIES = ("P1", "P2", "P3", "P4")
DISPOSITIONS = ("true_positive", "benign_true_positive", "false_positive", "duplicate", "insufficient_information")

TRANSITIONS: dict[tuple[str, str], frozenset[str]] = {
    (NEW, OPEN): ANALYST_ROLES | {SYSTEM},
    (OPEN, INVESTIGATING): ANALYST_ROLES,
    (INVESTIGATING, ESCALATED): ANALYST_ROLES,
    (ESCALATED, INVESTIGATING): LEAD_ROLES,
    (INVESTIGATING, RESOLVED): ANALYST_ROLES,
    (ESCALATED, RESOLVED): LEAD_ROLES,
    (RESOLVED, INVESTIGATING): ANALYST_ROLES,
    (RESOLVED, CLOSED): LEAD_ROLES,
    (NEW, CLOSED): LEAD_ROLES,
}


class TransitionRejected(ValueError):
    """The transition is not permitted or its guard is not met. Nothing changes."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class TransitionRequest:
    from_status: str
    to_status: str
    actor_role: str
    reason: str = ""
    disposition: str | None = None
    summary: str | None = None
    escalation_target: str | None = None
    merged_into_case_id: int | None = None


def priority_rank(priority: str) -> int:
    """1 for P1 (highest) to 4 for P4."""
    return PRIORITIES.index(priority) + 1


def higher_priority(a: str, b: str) -> str:
    return a if priority_rank(a) <= priority_rank(b) else b


def check_transition(request: TransitionRequest) -> None:
    """Raise ``TransitionRejected`` unless the transition and its guards are satisfied."""
    key = (request.from_status, request.to_status)
    if request.from_status not in STATUSES or request.to_status not in STATUSES:
        raise TransitionRejected("unknown_status", f"unknown status in {key}")
    if key not in TRANSITIONS:
        raise TransitionRejected("not_permitted", f"transition {request.from_status} -> {request.to_status} is not permitted")
    if request.actor_role not in TRANSITIONS[key]:
        raise TransitionRejected(
            "role_not_permitted",
            f"role {request.actor_role!r} may not perform {request.from_status} -> {request.to_status}",
        )
    if request.actor_role != SYSTEM and not request.reason.strip():
        raise TransitionRejected("reason_required", "a reason is required for every analyst transition")
    if request.to_status == ESCALATED and not (request.escalation_target or "").strip():
        raise TransitionRejected("escalation_target_required", "escalation requires a target")
    if request.to_status == RESOLVED:
        if request.disposition not in DISPOSITIONS:
            raise TransitionRejected("disposition_required", f"resolving requires a disposition from {list(DISPOSITIONS)}")
        if not (request.summary or "").strip():
            raise TransitionRejected("summary_required", "resolving requires a case summary")
    if key == (NEW, CLOSED) and request.merged_into_case_id is None:
        raise TransitionRejected("merge_target_required", "a New case can only be closed by merging it into another case")
