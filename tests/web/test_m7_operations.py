"""M7 approved additions: historical upload (Admin), web health check (read-only), case export, user management."""

from __future__ import annotations

import csv
import io
import json

import pytest
from sqlalchemy import func, select, text

from socmation.auth.principal import AuthorizationError
from socmation.cases.service import CaseError
from socmation.config.loader import load_settings
from socmation.config.settings import WazuhProfile
from socmation.persistence.models import Alert, AuditEvent, ConnectorState, IngestionRun, User
from socmation.persistence.types import utc_now
from socmation.web.export import export_case, neutralize
from socmation.web.operations import UploadError, import_upload, run_health_check, safe_name, upload_kind
from tests.m6support import ssh_failure
from tests.m7support import screen, seed_operations, text_of

CSV = ("rule_level,rule_id,rule_groups,decoder,event_name,protocol\n"
       '5,5710,"[""sshd""]",sshd,sshd: login,tcp\n'
       '10,5712,"[""sshd"",""authentication_failures""]",sshd,=HYPERLINK("http://x"),tcp\n')


def count(db, model, *where):
    with db.read() as session:
        return session.scalar(select(func.count()).select_from(model).where(*where))


# ----------------------------------------------------------------------------- uploads


def test_upload_is_admin_only(world):
    settings = load_settings(world["config"])
    for name in ("lead", "alice"):
        with pytest.raises(AuthorizationError):
            import_upload(world["db"], settings, world["people"][name], "a.csv", CSV.encode(), now=utc_now())
    assert count(world["db"], IngestionRun) == 0


def test_csv_upload_uses_m1_ingestion_keeps_provenance_and_replays(world):
    settings, admin = load_settings(world["config"]), world["people"]["admin"]
    first = import_upload(world["db"], settings, admin, "../../etc/passwd x.csv", CSV.encode(), now=utc_now())
    assert (first.status, first.rows_accepted, first.source_format) == ("completed", 2, "csv")
    second = import_upload(world["db"], settings, admin, "copy.csv", CSV.encode(), now=utc_now())
    assert (second.rows_accepted, second.rows_replayed) == (0, 2)
    with world["db"].read() as session:
        run = session.get(IngestionRun, first.run_id)
        stored = session.execute(select(Alert)).scalars().all()
        audits = session.execute(select(AuditEvent).where(AuditEvent.action == "ingest.upload")).scalars().all()
    assert run.source_system == "csv" and run.source_name == "passwd_x.csv"  # directory parts are dropped
    assert str(settings.database.path.parent / "uploads") in run.source_path and run.source_sha256
    assert len(stored) == 2 and {a.source_system for a in stored} == {"csv"}
    assert [a.actor for a in audits] == ["user:admin", "user:admin"] and json.loads(audits[0].detail_json)["accepted"] == 2


def test_jsonl_upload_and_rejected_file_types(world):
    settings, admin = load_settings(world["config"]), world["people"]["admin"]
    data = "\n".join(json.dumps(ssh_failure(s)) for s in range(3)).encode()
    summary = import_upload(world["db"], settings, admin, "alerts.jsonl", data, now=utc_now())
    assert (summary.status, summary.rows_accepted) == ("completed", 3)
    with pytest.raises(UploadError):
        upload_kind("payload.exe")
    with pytest.raises(UploadError):
        import_upload(world["db"], settings, admin, "empty.csv", b"", now=utc_now())
    assert safe_name("C:\\Users\\x\\My File (1).json") == "My_File_1_.json"


def test_upload_form_is_shown_to_admins_only(world):
    assert "Uploading historical files is limited to the Admin role." in text_of(screen("integrations", world["people"]["lead"]))
    admin = screen("integrations", world["people"]["admin"])
    assert admin.get("file_uploader") and not admin.exception


# ----------------------------------------------------------------------------- health check


def _profile(**tls):
    return WazuhProfile.model_validate({"id": "lab", "name": "Lab", "indexer": {
        "url": "https://127.0.0.1:9", "username": "socmation_reader", "password_secret": "WAZUH_INDEXER_PASSWORD",
        "connect_timeout_seconds": 2, "tls": tls}})


def test_health_check_is_read_only_lead_admin_and_tls_verified(world, monkeypatch):
    monkeypatch.setenv("SOCMATION_WAZUH_INDEXER_PASSWORD", "Sup3r-Secret-Reader!")
    db, people = world["db"], world["people"]
    with pytest.raises(AuthorizationError):
        run_health_check(people["alice"], _profile())
    with pytest.raises(UploadError):
        run_health_check(people["lead"], _profile(verify=False))
    with db.read() as session:
        before = [session.scalar(select(func.count()).select_from(m)) for m in (AuditEvent, ConnectorState, IngestionRun)]
    report, _ = run_health_check(people["lead"], _profile())
    assert report.verdict == "unreachable" and report.failed
    assert all("Sup3r-Secret-Reader!" not in s.message for s in report.steps)
    with db.read() as session:
        after = [session.scalar(select(func.count()).select_from(m)) for m in (AuditEvent, ConnectorState, IngestionRun)]
    assert after == before


# ----------------------------------------------------------------------------- export


def test_export_contains_case_alerts_timeline_disposition_and_neutralizes_csv(world):
    ids = seed_operations(world["db"])
    exported = export_case(world["db"], world["people"]["alice"], ids["brute"], now=utc_now())
    report = json.loads(exported.json_bytes)
    assert report["case"]["id"] == ids["brute"] and "disposition" in report["case"]
    assert report["alerts"] and report["timeline"] and "not verified maliciousness" in report["model_notice"]
    rows = list(csv.reader(io.StringIO(exported.csv_bytes.decode())))
    assert rows[0][0] == "alert_uid" and len(rows) == 1 + len(report["alerts"])
    assert all(not cell.startswith(("=", "+", "-", "@")) for row in rows for cell in row)
    with pytest.raises(CaseError):
        export_case(world["db"], world["people"]["alice"], 9999, now=utc_now())
    assert count(world["db"], AuditEvent, AuditEvent.action == "case.export") == 1


def test_neutralize_examples():
    assert neutralize("=SUM(A1)") == "'=SUM(A1)" and neutralize("  +1") == "'  +1" and neutralize("@x") == "'@x"
    assert neutralize("-2") == "'-2" and neutralize("\tcmd") == "'\tcmd" and neutralize("safe") == "safe"
    assert neutralize(None) == "" and neutralize(5) == "5"


# ----------------------------------------------------------------------------- user management


def test_admin_creates_a_lead_through_the_form_and_it_is_audited(world):
    at = screen("users", world["people"]["admin"])
    inputs = {t.label: t for t in at.text_input}
    inputs["Username"].input("Carol.Lead")
    inputs["Initial password"].input("a-long-enough-password")
    inputs["Repeat the password"].input("a-long-enough-password")
    next(s for s in at.selectbox if s.label == "Role").select("lead")
    next(b for b in at.button if b.label == "Create user").click().run()
    assert not at.exception and not at.error
    with world["db"].read() as session:
        user = session.execute(select(User).where(User.username == "carol.lead")).scalar_one()
        assert user.role == "lead" and user.password_hash.startswith("$argon2")
        assert session.execute(text("SELECT count(*) FROM audit_events WHERE action = 'user.create'")).scalar() == 4


def test_short_passwords_and_mismatches_are_refused(world):
    at = screen("users", world["people"]["admin"])
    inputs = {t.label: t for t in at.text_input}
    inputs["Username"].input("dave")
    inputs["Initial password"].input("short")
    inputs["Repeat the password"].input("short")
    next(b for b in at.button if b.label == "Create user").click().run()
    assert any("at least" in e.value for e in at.error)
    assert count(world["db"], User, User.username == "dave") == 0
