import pytest

from app.queue import execute_scan_job
from app.security import CONFIRMATION_STATEMENT


@pytest.mark.asyncio
async def test_source_scan_rejected_without_confirmation(test_env):
    client = test_env["client"]
    resp = client.post(
        "/api/scans/upload-source",
        json={
            "files": [{"filename": "AndroidManifest.xml", "content": "<manifest package='a.b'/>"}],
            "authorization_confirmed": False,
        },
    )
    assert resp.status_code == 400
    assert "Authorization confirmation is mandatory" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_source_scan_detects_manifest_and_code_vulnerabilities_with_line_numbers(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    settings = test_env["settings"]

    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.myfirstapp">
    <application
        android:allowBackup="true"
        android:debuggable="true"
        android:usesCleartextTraffic="true">
        <activity android:name=".SecretActivity" android:exported="true" />
    </application>
</manifest>"""

    kotlin_src = """package com.example.myfirstapp
import javax.crypto.Cipher

class CryptoHelper {
    val api_key = "PRACTICE_SOURCE_KEY_987654321"
    fun encrypt() = Cipher.getInstance("DES")
}"""

    resp = client.post(
        "/api/scans/upload-source",
        json={
            "files": [
                {"filename": "AndroidManifest.xml", "content": manifest},
                {"filename": "CryptoHelper.kt", "content": kotlin_src},
            ],
            "authorization_confirmed": True,
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )
    assert resp.status_code == 201
    scan_id = resp.json()["id"]

    await execute_scan_job(scan_id, session_factory, settings)

    scan = client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "completed"
    assert scan["analyzer_used"] == "source_static"
    assert scan["package_name"] == "com.example.myfirstapp"

    findings = client.get(f"/api/scans/{scan_id}/findings").json()
    categories = {f["category"] for f in findings}
    assert {"debuggable_app", "allow_backup", "cleartext_traffic", "exported_component", "hardcoded_secret", "weak_crypto"} <= categories
    for f in findings:
        assert f["file_path"] is not None
        assert f["line_number"] is not None and f["line_number"] >= 1


@pytest.mark.asyncio
async def test_demo_practice_endpoint_requires_confirmation_and_runs_scan(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    settings = test_env["settings"]

    bad = client.post("/api/scans/demo-practice", json={"authorization_confirmed": False})
    assert bad.status_code == 400

    ok = client.post(
        "/api/scans/demo-practice",
        json={
            "authorization_confirmed": True,
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )
    assert ok.status_code == 201
    scan_id = ok.json()["id"]

    await execute_scan_job(scan_id, session_factory, settings)
    scan = client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "completed"
    assert scan["severity_counts"]["total"] >= 6

    dl = client.get("/api/scans/demo-practice/download")
    assert dl.status_code == 200
    assert dl.content.startswith(b"PK\x03\x04")
