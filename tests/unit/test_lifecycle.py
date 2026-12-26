"""Case lifecycle rules (Requirements 12.1-12.6). Pure, exhaustive."""

from __future__ import annotations

import itertools

import pytest

from socmation.cases.lifecycle import (
    CLOSED,
    ESCALATED,
    INVESTIGATING,
    NEW,
    OPEN,
    RESOLVED,
    STATUSES,
    TRANSITIONS,
    TransitionRejected,
    TransitionRequest,
    check_transition,
    higher_priority,
    priority_rank,
)

ROLES = ("system", "l1", "lead", "admin")
EXPECTED = {
    (NEW, OPEN): {"system", "l1", "lead", "admin"},
    (OPEN, INVESTIGATING): {"l1", "lead", "admin"},
    (INVESTIGATING, ESCALATED): {"l1", "lead", "admin"},
    (ESCALATED, INVESTIGATING): {"lead", "admin"},
    (INVESTIGATING, RESOLVED): {"l1", "lead", "admin"},
    (ESCALATED, RESOLVED): {"lead", "admin"},
    (RESOLVED, INVESTIGATING): {"l1", "lead", "admin"},
    (RESOLVED, CLOSED): {"lead", "admin"},
    (NEW, CLOSED): {"lead", "admin"},
}


def full_request(from_status, to_status, role):
    return TransitionRequest(
        from_status=from_status, to_status=to_status, actor_role=role, reason="because",
        disposition="false_positive", summary="checked", escalation_target="L2 on-call", merged_into_case_id=99,
    )


def test_statuses_match_requirement_12_1():
    assert STATUSES == ("new", "open", "investigating", "escalated", "resolved", "closed")


def test_transition_table_matches_design():
    assert {k: set(v) for k, v in TRANSITIONS.items()} == EXPECTED


@pytest.mark.parametrize("from_status, to_status, role", list(itertools.product(STATUSES, STATUSES, ROLES)))
def test_exhaustive_transition_matrix(from_status, to_status, role):
    request = full_request(from_status, to_status, role)
    if role in EXPECTED.get((from_status, to_status), set()):
        check_transition(request)
    else:
        with pytest.raises(TransitionRejected) as info:
            check_transition(request)
        assert info.value.code in ("not_permitted", "role_not_permitted")


@pytest.mark.parametrize("to_status", [RESOLVED, CLOSED])
@pytest.mark.parametrize("from_status", STATUSES)
def test_system_can_never_resolve_or_close(from_status, to_status):
    with pytest.raises(TransitionRejected):
        check_transition(full_request(from_status, to_status, "system"))


def test_analyst_transitions_need_a_reason_but_system_open_does_not():
    with pytest.raises(TransitionRejected, match="reason"):
        check_transition(TransitionRequest(OPEN, INVESTIGATING, "l1", reason="  "))
    check_transition(TransitionRequest(NEW, OPEN, "system"))


def test_escalation_requires_target():
    with pytest.raises(TransitionRejected) as info:
        check_transition(TransitionRequest(INVESTIGATING, ESCALATED, "l1", reason="r", escalation_target=" "))
    assert info.value.code == "escalation_target_required"


@pytest.mark.parametrize(
    "disposition, summary, code",
    [(None, "s", "disposition_required"), ("maybe", "s", "disposition_required"), ("false_positive", "", "summary_required")],
)
def test_resolution_requires_disposition_and_summary(disposition, summary, code):
    with pytest.raises(TransitionRejected) as info:
        check_transition(TransitionRequest(INVESTIGATING, RESOLVED, "l1", reason="r", disposition=disposition, summary=summary))
    assert info.value.code == code


def test_new_to_closed_requires_merge_target():
    with pytest.raises(TransitionRejected) as info:
        check_transition(TransitionRequest(NEW, CLOSED, "lead", reason="r", disposition="duplicate", summary="s"))
    assert info.value.code == "merge_target_required"


def test_priority_helpers():
    assert [priority_rank(p) for p in ("P1", "P2", "P3", "P4")] == [1, 2, 3, 4]
    assert higher_priority("P3", "P1") == "P1" and higher_priority("P2", "P2") == "P2"
