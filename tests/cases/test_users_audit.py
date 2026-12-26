"""Users, authentication, authorization and the audit chain (Requirements 18, 19)."""

from __future__ import annotations

import subprocess
import sys

import pytest
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from socmation.audit.writer import AuditWriter, stored_events, verify_chain, verify_events
from socmation.auth.principal import AuthorizationError, Principal
from socmation.auth.users import AuthenticationError, UserError, UserService
from socmation.config.loader import load_settings
from socmation.config.settings import UiConfig
from socmation.persistence.models import AuditEvent, User
from tests.conftest import CONFIG_PATH, PROJECT_ROOT
from tests.dbsupport import make_database
from tests.m4support import NOW, PASSWORD, Clock


def audit_rows(db):
    with db.read() as session:
        return session.execute(select(AuditEvent).order_by(AuditEvent.id)).scalars().all()


# ----------------------------------------------------------------------------- users and authentication


def test_bootstrap_only_into_empty_user_table(db):
    service = UserService(db)
    admin = service.bootstrap_admin("Admin", PASSWORD)
    assert admin.name == "admin" and admin.role == "admin"
    with pytest.raises(UserError, match="already exist"):
        service.bootstrap_admin("second", PASSWORD)


def test_only_an_argon2_hash_is_stored(db, people):
    with db.read() as session:
        user = session.execute(select(User).where(User.username == "alice")).scalar_one()
    assert user.password_hash.startswith("$argon2id$") and PASSWORD not in user.password_hash
    with db.engine.connect() as connection:
        dump = "\n".join(connection.connection.driver_connection.iterdump())
    assert PASSWORD not in dump


def test_authentication_success_and_identical_failures(db, people):
    service = UserService(db, clock=Clock())
    principal = service.authenticate("ALICE ", PASSWORD)
    assert (principal.name, principal.role) == ("alice", "l1")
    failures = []
    for username, password in (("alice", "wrong password!!"), ("nobody", PASSWORD)):
        with pytest.raises(AuthenticationError) as info:
            service.authenticate(username, password)
        failures.append(str(info.value))
    admin = people["admin"]
    service.set_active(admin, people["bob"].user_id, False)
    with pytest.raises(AuthenticationError) as info:
        service.authenticate("bob", PASSWORD)
    failures.append(str(info.value))
    assert len(set(failures)) == 1
    logins = [e for e in audit_rows(db) if e.action == "auth.login"]
    assert [e.outcome for e in logins] == ["success", "denied", "denied", "denied"]
    assert all(PASSWORD not in e.detail_json and "wrong password" not in e.detail_json for e in logins)


def test_user_management_requires_admin_and_denials_are_audited(db, people):
    service = UserService(db)
    for actor in (people["lead"], people["alice"]):
        with pytest.raises(AuthorizationError):
            service.create_user(actor, "mallory", PASSWORD, "admin")
    denied = [e for e in audit_rows(db) if e.action == "user.create" and e.outcome == "denied"]
    assert len(denied) == 2
    with db.read() as session:
        assert session.execute(select(User).where(User.username == "mallory")).first() is None


@pytest.mark.parametrize("username, password, role", [
    ("ab", PASSWORD, "l1"), ("bad name", PASSWORD, "l1"), ("carol", "short", "l1"), ("carol", PASSWORD, "root"),
])
def test_user_validation(db, people, username, password, role):
    with pytest.raises(UserError):
        UserService(db).create_user(people["admin"], username, password, role)


def test_duplicate_username_and_self_disable_refused(db, people):
    service = UserService(db)
    with pytest.raises(UserError, match="already exists"):
        service.create_user(people["admin"], "Alice", PASSWORD, "l1")
    with pytest.raises(UserError, match="own account"):
        service.set_active(people["admin"], people["admin"].user_id, False)


def test_principal_validation():
    with pytest.raises(ValueError):
        Principal("x", "root", 1)
    with pytest.raises(ValueError):
        Principal("x", "system", 5)
    with pytest.raises(ValueError):
        Principal("x", "l1", None)


def test_ui_binds_to_loopback_by_default():
    ui = load_settings(CONFIG_PATH).ui
    assert (ui.host, ui.allow_remote_access) == ("127.0.0.1", False)
    with pytest.raises(ValidationError):
        UiConfig(host="0.0.0.0")
    assert UiConfig(host="0.0.0.0", allow_remote_access=True).host == "0.0.0.0"


def test_bootstrap_cli(tmp_path, monkeypatch):
    db_path = tmp_path / "cli.db"
    make_database(db_path).dispose()
    env = dict(__import__("os").environ, BOOT_PW=PASSWORD)
    command = [sys.executable, "-m", "socmation.auth.users_cli", "--database", str(db_path), "bootstrap-admin", "root-admin", "--password-env", "BOOT_PW"]
    first = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, env=env, timeout=120)
    assert first.returncode == 0 and "created administrator root-admin" in first.stdout
    assert PASSWORD not in first.stdout + first.stderr
    second = subprocess.run(command, capture_output=True, text=True, cwd=PROJECT_ROOT, env=env, timeout=120)
    assert second.returncode == 1 and "already exist" in second.stdout


# ----------------------------------------------------------------------------- audit chain


def test_chain_verifies_and_links(db, people):
    with db.read() as session:
        result = verify_chain(session)
        events = stored_events(session)
    assert result.valid and result.checked == len(events) >= 4
    assert events[0]["prev_hash"] == "0" * 64
    assert all(b["prev_hash"] == a["entry_hash"] for a, b in zip(events, events[1:]))
    assert [e["id"] for e in events] == list(range(1, len(events) + 1))


@pytest.mark.parametrize("field, value", [
    ("actor", "user:mallory"), ("action", "x"), ("outcome", "denied"), ("detail_json", "{}"),
    ("created_at", "2000-01-01T00:00:00.000000+00:00"), ("target_id", "999"),
])
def test_tampering_with_any_field_is_detected(db, people, field, value):
    with db.read() as session:
        events = stored_events(session)
    tampered = [dict(e) for e in events]
    tampered[1][field] = value
    result = verify_events(tampered)
    assert not result.valid and result.first_invalid_id == 2


def test_removal_and_reordering_are_detected(db, people):
    with db.read() as session:
        events = stored_events(session)
    assert not verify_events(events[:1] + events[2:]).valid
    assert not verify_events([events[1], events[0]] + events[2:]).valid
    assert verify_events(events[:2]).valid  # a prefix is a valid chain


def test_database_refuses_audit_update_and_delete(db, people):
    for statement in ("UPDATE audit_events SET actor = 'x' WHERE id = 1", "DELETE FROM audit_events WHERE id = 1"):
        with pytest.raises(IntegrityError, match="audit_events"):
            with db.write() as session:
                session.execute(text(statement))
    with db.read() as session:
        assert verify_chain(session).valid


def test_unknown_actor_role_refused(db):
    with db.write() as session:
        with pytest.raises(ValueError):
            AuditWriter(session).append(actor="x", actor_role="root", action="a", target_type="t", target_id=None, at=NOW)
