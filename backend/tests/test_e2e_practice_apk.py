import pytest

from app.models import GeneratedReport
from app.queue import execute_scan_job
from app.security import CONFIRMATION_STATEMENT
from tests.conftest import build_practice_apk_bytes


@pytest.mark.asyncio
async def test_e2e_practice_apk_scan_findings_and_report_export(test_env):
    client = test_env["client"]
    session_factory = test_env["session_factory"]
    settings = test_env["settings"]

    # 1. Health check
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["database"] == "ok"

    # 2. Upload deliberately vulnerable practice APK with authorization confirmed
    apk_bytes = build_practice_apk_bytes()
    upload_resp = client.post(
        "/api/scans/upload",
        files={"file": ("practice_diva_demo.apk", apk_bytes, "application/vnd.android.package-archive")},
        data={
            "authorization_confirmed": "true",
            "confirmation_text": CONFIRMATION_STATEMENT,
        },
    )
    assert upload_resp.status_code == 201
    scan_id = upload_resp.json()["id"]

    # 3. Start scan and execute worker
    start_resp = client.post(f"/api/scans/{scan_id}/start")
    assert start_resp.status_code == 200
    assert start_resp.json()["status"] == "queued"

    await execute_scan_job(scan_id, session_factory, settings)

    # 4. Verify completed scan metadata and findings dashboard payload
    scan_resp = client.get(f"/api/scans/{scan_id}")
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert scan_data["status"] == "completed"
    assert scan_data["package_name"] == "edu.course.practice.vulnapp"
    assert scan_data["severity_counts"]["total"] >= 6

    findings_resp = client.get(f"/api/scans/{scan_id}/findings")
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    categories = {f["category"] for f in findings}
    assert "debuggable_app" in categories
    assert "allow_backup" in categories
    assert "cleartext_traffic" in categories
    assert "exported_component" in categories
    assert "weak_crypto" in categories
    assert "hardcoded_secret" in categories

    for f in findings:
        assert f["cwe_id"].startswith("CWE-")
        assert "MASVS-" in f["masvs_id"]
        assert f["evidence"]
        assert len(f["remediation_steps"]) >= 2

    # 5. Export Markdown report and download it
    md_resp = client.post(f"/api/scans/{scan_id}/reports", json={"format": "markdown"})
    assert md_resp.status_code == 201
    md_data = md_resp.json()
    assert "# APK Security Assessment & Remediation Report" in md_data["preview_markdown"]
    md_dl = client.get(f"/api/scans/{scan_id}/reports/{md_data['id']}/download")
    assert md_dl.status_code == 200
    assert "debuggable" in md_dl.text.lower()

    second_md_resp = client.post(
        f"/api/scans/{scan_id}/reports", json={"format": "markdown"}
    )
    assert second_md_resp.status_code == 201
    with session_factory() as db:
        markdown_reports = (
            db.query(GeneratedReport)
            .filter(
                GeneratedReport.scan_id == scan_id,
                GeneratedReport.format == "markdown",
            )
            .all()
        )
        assert len({report.file_path for report in markdown_reports}) == 2

    # 6. Export PDF report and download it
    pdf_resp = client.post(f"/api/scans/{scan_id}/reports", json={"format": "pdf"})
    assert pdf_resp.status_code == 201
    pdf_dl = client.get(f"/api/scans/{scan_id}/reports/{pdf_resp.json()['id']}/download")
    assert pdf_dl.status_code == 200
    assert pdf_dl.content.startswith(b"%PDF-")

    # 7. Verify optional LLM remediation endpoint returns safe disabled message when off
    first_id = findings[0]["id"]
    llm_resp = client.post(
        f"/api/findings/{first_id}/llm-remediate",
        json={"code_snippet": 'android:debuggable="true"'},
    )
    assert llm_resp.status_code == 200
    assert llm_resp.json()["enabled"] is False
