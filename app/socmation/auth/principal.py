"""Principals and role checks (Requirements 18.3, 18.4).

Every Service Layer operation receives a ``Principal`` and checks its role
itself, so authorization never depends on what the UI shows or hides.
"""

from __future__ import annotations

from dataclasses import dataclass

L1, LEAD, ADMIN, SYSTEM_ROLE = "l1", "lead", "admin", "system"
USER_ROLES = (L1, LEAD, ADMIN)

# Operation -> roles allowed. "system" is the automated case engine.
PERMISSIONS: dict[str, frozenset[str]] = {
    "case.view": frozenset({L1, LEAD, ADMIN}),
    "case.create": frozenset({L1, LEAD, ADMIN, SYSTEM_ROLE}),
    "case.transition": frozenset({L1, LEAD, ADMIN, SYSTEM_ROLE}),  # per-transition roles in cases.lifecycle
    "case.assign_self": frozenset({L1, LEAD, ADMIN}),
    "case.assign_other": frozenset({LEAD, ADMIN, SYSTEM_ROLE}),
    "case.set_priority": frozenset({L1, LEAD, ADMIN}),
    "case.lower_priority": frozenset({LEAD, ADMIN}),
    "case.attach_alert": frozenset({L1, LEAD, ADMIN, SYSTEM_ROLE}),
    "case.merge": frozenset({LEAD, ADMIN}),
    "user.manage": frozenset({ADMIN}),
    "audit.verify": frozenset({LEAD, ADMIN}),
    # M5
    "evidence.add": frozenset({L1, LEAD, ADMIN, SYSTEM_ROLE}),
    "task.manage": frozenset({L1, LEAD, ADMIN, SYSTEM_ROLE}),
    "task.cancel_required": frozenset({LEAD, ADMIN}),
    "approval.request": frozenset({L1, LEAD, ADMIN, SYSTEM_ROLE}),
    "approval.decide": frozenset({LEAD}),  # Requirement 16.2: only the L2/Lead role decides
}


class AuthorizationError(PermissionError):
    def __init__(self, principal: "Principal", operation: str) -> None:
        self.operation = operation
        super().__init__(f"{principal.name} ({principal.role}) is not permitted to perform {operation}")


@dataclass(frozen=True)
class Principal:
    """Who is acting. ``user_id`` is None for the system actor."""

    name: str
    role: str
    user_id: int | None = None

    def __post_init__(self) -> None:
        if self.role not in USER_ROLES + (SYSTEM_ROLE,):
            raise ValueError(f"unknown role {self.role!r}")
        if (self.role == SYSTEM_ROLE) != (self.user_id is None):
            raise ValueError("only the system principal has no user id")

    @property
    def is_system(self) -> bool:
        return self.role == SYSTEM_ROLE

    @property
    def audit_name(self) -> str:
        return self.name if self.is_system else f"user:{self.name}"

    def can(self, operation: str) -> bool:
        return self.role in PERMISSIONS[operation]

    def require(self, operation: str) -> None:
        if not self.can(operation):
            raise AuthorizationError(self, operation)


SYSTEM = Principal(name="system:case_engine", role=SYSTEM_ROLE)
WORKFLOW = Principal(name="system:workflow", role=SYSTEM_ROLE)
