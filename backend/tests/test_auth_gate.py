from app.models import AuditLog, Scan
from app.security import CONFIRMATION_STATEMENT
from tests.conftest import build_practice_apk_bytes


def test_upload_rejected_without_authorization_confirmation(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    apk_bytes = build_practice_apk_bytes()

    resp = client.post(
        "/api/scans/upload",
        files={"file": ("diva-practice.apk", apk_bytes, "application/vnd.android.package-archive")},
        data={"authorization_confirmed": "false"},
    )
    assert resp.status_code == 400
    assert "Authorization confirmation is mandatory" in resp.json()["detail"]

    with session_factory() as db:
        assert db.query(Scan).count() == 0
        logs = db.query(AuditLog).all()
        assert len(logs) == 1
        assert logs[0].action == "upload_rejected"
        assert logs[0].user_confirmed is False


def test_start_scan_blocked_when_db_confirmation_is_false(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]

    with session_factory() as db:
        scan = Scan(
            id="unconfirmed-scan-1",
            original_filename="unconfirmed.apk",
            sanitized_filename="unconfirmed.apk",
            quarantine_path=str(test_env["tmp_path"] / "quarantine" / "unconfirmed.apk"),
            file_size_bytes=1024,
            sha256_hash="0" * 64,
            status="uploaded",
            authorization_confirmed=False,
            confirmation_text="Not confirmed",
        )
        db.add(scan)
        db.commit()

    resp = client.post("/api/scans/unconfirmed-scan-1/start")
    assert resp.status_code == 403
    assert "without authorization confirmation" in resp.json()["detail"]

    with session_factory() as db:
        logs = db.query(AuditLog).filter(AuditLog.scan_id == "unconfirmed-scan-1").all()
        assert len(logs) == 1
        assert logs[0].action == "scan_rejected_unconfirmed"


def test_upload_accepted_writes_audit_log(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    apk_bytes = build_practice_apk_bytes()

    resp = client.post(
        "/api/scans/upload",
        files={"file": ("diva-practice.apk", apk_bytes, "application/vnd.android.package-archive")},
        data={
            "authorization_confirmed": "true",
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )
    assert resp.status_code == 201
    payload = resp.json()
    assert payload["authorization_confirmed"] is True
    assert payload["status"] == "uploaded"

    with session_factory() as db:
        logs = db.query(AuditLog).filter(AuditLog.scan_id == payload["id"]).all()
        assert len(logs) == 1
        assert logs[0].action == "upload_accepted"
        assert logs[0].user_confirmed is True
        assert logs[0].sha256_hash == payload["sha256_hash"]


def test_upload_rejects_confirmation_checkbox_without_exact_statement(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]

    resp = client.post(
        "/api/scans/upload",
        files={
            "file": (
                "practice.apk",
                build_practice_apk_bytes(),
                "application/vnd.android.package-archive",
            )
        },
        data={
            "authorization_confirmed": "true",
            "confirmation_text": "I confirm.",
        },
    )

    assert resp.status_code == 400
    with session_factory() as db:
        assert db.query(Scan).count() == 0
        rejected = db.query(AuditLog).one()
        assert rejected.action == "upload_rejected"
        assert rejected.user_confirmed is False
