"""User accounts and authentication (Requirements 18.1-18.4, task 18.1).

* Passwords are stored only as argon2id hashes (argon2-cffi defaults).
* Authentication failures are indistinguishable (unknown user, wrong password
  and disabled account all give the same error) and are audited without the
  submitted password.
* Account changes require the ``admin`` role, except bootstrapping the very
  first administrator into an empty user table.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import func, select

from socmation.audit.writer import AuditWriter
from socmation.auth.principal import USER_ROLES, AuthorizationError, Principal
from socmation.persistence.database import Database
from socmation.persistence.models import User
from socmation.persistence.types import utc_now

_USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}")
_HASHER = PasswordHasher()


class AuthenticationError(Exception):
    """Login failed. The message never reveals which part was wrong."""

    def __init__(self) -> None:
        super().__init__("invalid username or password")


class UserError(ValueError):
    pass


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


class UserService:
    def __init__(self, database: Database, *, min_password_length: int = 12, clock: Callable[[], datetime] = utc_now) -> None:
        self.database = database
        self.min_password_length = min_password_length
        self.clock = clock

    def _validate(self, username: str, password: str, role: str) -> str:
        canonical = username.strip().lower()
        if not _USERNAME.fullmatch(canonical):
            raise UserError("username must be 3-64 characters: lowercase letters, digits, '.', '_' or '-'")
        if role not in USER_ROLES:
            raise UserError(f"role must be one of {list(USER_ROLES)}")
        if len(password) < self.min_password_length:
            raise UserError(f"password must have at least {self.min_password_length} characters")
        return canonical

    def bootstrap_admin(self, username: str, password: str, display_name: str | None = None) -> Principal:
        """Create the first administrator. Refused once any user exists."""
        canonical = self._validate(username, password, "admin")
        now = self.clock()
        with self.database.write() as session:
            if session.execute(select(func.count()).select_from(User)).scalar_one():
                raise UserError("users already exist; use an administrator account to add users")
            user = self._insert(session, canonical, password, "admin", display_name, now)
            AuditWriter(session).append(
                actor="system:bootstrap", actor_role="system", action="user.bootstrap_admin", target_type="user",
                target_id=user.id, detail={"username": canonical, "role": "admin"}, at=now,
            )
            return Principal(canonical, "admin", user.id)

    def create_user(
        self, actor: Principal, username: str, password: str, role: str, display_name: str | None = None
    ) -> int:
        self._require(actor, "user.manage", "user.create")
        canonical = self._validate(username, password, role)
        now = self.clock()
        with self.database.write() as session:
            if session.execute(select(User.id).where(User.username == canonical)).first():
                raise UserError(f"user {canonical!r} already exists")
            user = self._insert(session, canonical, password, role, display_name, now)
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="user.create", target_type="user",
                target_id=user.id, detail={"username": canonical, "role": role}, at=now,
            )
            return user.id

    def set_active(self, actor: Principal, user_id: int, active: bool) -> None:
        self._require(actor, "user.manage", "user.set_active")
        now = self.clock()
        with self.database.write() as session:
            user = session.get(User, user_id)
            if user is None:
                raise UserError(f"user {user_id} does not exist")
            if user.id == actor.user_id and not active:
                raise UserError("administrators cannot disable their own account")
            user.is_active, user.updated_at = active, now
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action="user.set_active", target_type="user",
                target_id=user_id, detail={"active": active}, at=now,
            )

    def authenticate(self, username: str, password: str) -> Principal:
        canonical = username.strip().lower()
        now = self.clock()
        with self.database.write() as session:
            user = session.execute(select(User).where(User.username == canonical)).scalar_one_or_none()
            ok = False
            if user is not None and user.is_active:
                try:
                    ok = _HASHER.verify(user.password_hash, password)
                except (VerifyMismatchError, VerificationError, InvalidHashError):
                    ok = False
            else:
                _HASHER.hash(password)  # comparable cost whether or not the user exists
            audit = AuditWriter(session)
            if not ok:
                audit.append(
                    actor=f"user:{canonical}", actor_role="anonymous", action="auth.login", target_type="user",
                    target_id=user.id if user else None, outcome="denied", detail={"username": canonical}, at=now,
                )
            else:
                if _HASHER.check_needs_rehash(user.password_hash):
                    user.password_hash = _HASHER.hash(password)
                user.last_login_at = now
                audit.append(
                    actor=f"user:{canonical}", actor_role=user.role, action="auth.login", target_type="user",
                    target_id=user.id, detail={}, at=now,
                )
                principal = Principal(user.username, user.role, user.id)
        if not ok:
            raise AuthenticationError()
        return principal

    # ------------------------------------------------------------------ internals

    def _insert(self, session, username, password, role, display_name, now) -> User:
        user = User(
            username=username, display_name=display_name or username, password_hash=hash_password(password),
            role=role, is_active=True, created_at=now, updated_at=now,
        )
        session.add(user)
        session.flush()
        return user

    def _require(self, actor: Principal, operation: str, action: str) -> None:
        """Refuse unauthorized operations; the denial is audited in its own committed transaction."""
        if actor.can(operation):
            return
        with self.database.write() as session:
            AuditWriter(session).append(
                actor=actor.audit_name, actor_role=actor.role, action=action, target_type="user", target_id=None,
                outcome="denied", detail={"operation": operation}, at=self.clock(),
            )
        raise AuthorizationError(actor, operation)
