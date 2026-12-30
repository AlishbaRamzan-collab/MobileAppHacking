import hashlib
from pathlib import Path

import pytest

from app.models import AuditLog, Finding, Scan
from app.queue import execute_scan_job
from app.security import CONFIRMATION_STATEMENT, UploadValidationError, sanitize_filename
from tests.conftest import build_practice_apk_bytes


def test_filename_sanitization_blocks_path_traversal():
    with pytest.raises(UploadValidationError):
        sanitize_filename("../../etc/passwd.apk")
    with pytest.raises(UploadValidationError):
        sanitize_filename("not_an_apk.zip")
    assert sanitize_filename("My Practice App!.apk") == "My_Practice_App_.apk"


def test_upload_rejects_non_apk_magic_bytes(test_env):
    client = test_env["client"]
    resp = client.post(
        "/api/scans/upload",
        files={"file": ("fake.apk", b"NOT_A_ZIP_HEADER", "application/octet-stream")},
        data={
            "authorization_confirmed": "true",
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )
    assert resp.status_code == 400
    assert "magic header" in resp.json()["detail"]


def test_upload_rejects_oversized_file_and_audits_full_hash(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    settings = test_env["settings"]
    settings.max_apk_size_mb = 0
    apk_bytes = build_practice_apk_bytes()

    resp = client.post(
        "/api/scans/upload",
        files={"file": ("practice.apk", apk_bytes, "application/vnd.android.package-archive")},
        data={
            "authorization_confirmed": "true",
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )

    assert resp.status_code == 400
    assert "exceeds maximum allowed size" in resp.json()["detail"]
    with session_factory() as db:
        audit = db.query(AuditLog).one()
        assert audit.action == "upload_validation_failed"
        assert audit.sha256_hash == hashlib.sha256(apk_bytes).hexdigest()
    assert list(Path(settings.upload_quarantine_dir).iterdir()) == []


@pytest.mark.asyncio
async def test_scan_orchestration_uses_mobsf_when_available(test_env, monkeypatch):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    settings = test_env["settings"]
    observed_stages = []

    apk_bytes = build_practice_apk_bytes()
    upload_resp = client.post(
        "/api/scans/upload",
        files={"file": ("practice.apk", apk_bytes, "application/vnd.android.package-archive")},
        data={
            "authorization_confirmed": "true",
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )
    assert upload_resp.status_code == 201
    scan_id = upload_resp.json()["id"]

    async def fake_mobsf_scan(**kwargs):
        await kwargs["on_progress"]("mobsf_uploading", "Uploading APK to MobSF...")
        with session_factory() as db:
            observed_stages.append(db.get(Scan, scan_id).progress_stage)
        await kwargs["on_progress"]("mobsf_analyzing", "MobSF is analyzing the APK.")
        return (
            "mobsf-hash-123",
            {"package_name": "edu.course.mobsf", "version_name": "2.0"},
            [
                {
                    "category": "debuggable_app",
                    "title": "App is debuggable (MobSF)",
                    "severity": "High",
                    "cvss_score": 7.8,
                    "cwe_id": "CWE-489",
                    "masvs_id": "MASVS-RESILIENCE-1 / MASTG-TEST-0038",
                    "file_path": "AndroidManifest.xml",
                    "line_number": 5,
                    "evidence": 'android:debuggable="true"',
                    "description": "Debuggable flag enabled",
                    "remediation_summary": "Disable debuggable in release",
                    "remediation_why": "Allows debugger attachment",
                    "remediation_steps": '["Remove debuggable flag"]',
                    "code_example": "isDebuggable = false",
                }
            ],
        )

    monkeypatch.setattr("app.queue.run_mobsf_scan", fake_mobsf_scan)

    client.post(f"/api/scans/{scan_id}/start")
    await execute_scan_job(scan_id, session_factory, settings)

    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == "completed"
        assert scan.progress_stage == "completed"
        assert scan.analyzer_used == "mobsf"
        assert scan.mobsf_hash == "mobsf-hash-123"
        assert scan.package_name == "edu.course.mobsf"
        findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
        assert len(findings) == 1
        assert findings[0].category == "debuggable_app"
    assert observed_stages == ["mobsf_uploading"]
    await execute_scan_job(scan_id, session_factory, settings)
    with session_factory() as db:
        assert (
            db.query(AuditLog)
            .filter(AuditLog.scan_id == scan_id, AuditLog.action == "scan_completed")
            .count()
            == 1
        )


@pytest.mark.asyncio
async def test_scan_orchestration_falls_back_when_mobsf_unavailable(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    settings = test_env["settings"]

    apk_bytes = build_practice_apk_bytes()
    upload_resp = client.post(
        "/api/scans/upload",
        files={"file": ("practice_fallback.apk", apk_bytes, "application/vnd.android.package-archive")},
        data={
            "authorization_confirmed": "true",
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )
    scan_id = upload_resp.json()["id"]

    client.post(f"/api/scans/{scan_id}/start")
    await execute_scan_job(scan_id, session_factory, settings)

    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == "completed"
        assert scan.analyzer_used == "builtin_fallback"
        assert db.query(Finding).filter(Finding.scan_id == scan_id).count() >= 4
