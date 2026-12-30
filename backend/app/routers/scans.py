import asyncio
import hashlib
import json
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.models import AuditLog, Finding, Scan
from app.schemas import (
    DemoPracticeRequest,
    FindingResponse,
    ScanResponse,
    SeverityCounts,
    SourceScanRequest,
)
from app.security import (
    CONFIRMATION_STATEMENT,
    UploadValidationError,
    compute_sha256,
    quarantine_apk,
    quarantine_apk_stream,
    quarantine_source_bundle,
    sanitize_filename,
)
from app.services.practice_fixture import build_practice_apk_bytes
from app.services.remediation import SEVERITY_ORDER

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _hash_upload_stream(stream) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    stream.seek(0)
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
    stream.seek(0)
    return digest.hexdigest(), size


def _build_severity_counts(findings: list[Finding]) -> SeverityCounts:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return SeverityCounts(**counts, total=len(findings))


def to_scan_response(scan: Scan) -> ScanResponse:
    return ScanResponse(
        id=scan.id,
        original_filename=scan.original_filename,
        sanitized_filename=scan.sanitized_filename,
        file_size_bytes=scan.file_size_bytes,
        sha256_hash=scan.sha256_hash,
        package_name=scan.package_name,
        version_name=scan.version_name,
        status=scan.status,
        analyzer_used=scan.analyzer_used,
        progress_stage=scan.progress_stage,
        progress_message=scan.progress_message,
        authorization_confirmed=scan.authorization_confirmed,
        confirmation_text=scan.confirmation_text,
        error_message=scan.error_message,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        severity_counts=_build_severity_counts(list(scan.findings)),
    )


def to_finding_response(finding: Finding) -> FindingResponse:
    try:
        steps = json.loads(finding.remediation_steps) if finding.remediation_steps else []
    except json.JSONDecodeError:
        steps = [finding.remediation_steps] if finding.remediation_steps else []

    return FindingResponse(
        id=finding.id,
        scan_id=finding.scan_id,
        category=finding.category,
        title=finding.title,
        severity=finding.severity,
        cvss_score=finding.cvss_score,
        cwe_id=finding.cwe_id,
        masvs_id=finding.masvs_id,
        file_path=finding.file_path,
        line_number=finding.line_number,
        evidence=finding.evidence,
        description=finding.description,
        remediation_summary=finding.remediation_summary,
        remediation_why=finding.remediation_why,
        remediation_steps=steps,
        code_example=finding.code_example,
        llm_suggestion=finding.llm_suggestion,
        created_at=finding.created_at,
    )


@router.post("/upload", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def upload_apk(
    file: UploadFile = File(...),
    authorization_confirmed: bool = Form(False),
    confirmation_text: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanResponse:
    filename = file.filename or "unknown.apk"
    confirmation_valid = (
        authorization_confirmed
        and confirmation_text.strip() == CONFIRMATION_STATEMENT
    )

    if not confirmation_valid:
        sha256_hash, file_size_bytes = await asyncio.to_thread(
            _hash_upload_stream, file.file
        )
        db.add(
            AuditLog(
                scan_id=None,
                action="upload_rejected",
                filename=Path(filename.replace("\\", "/")).name[:255] or "unknown.apk",
                sha256_hash=sha256_hash,
                user_confirmed=False,
                confirmation_statement=confirmation_text,
                details=(
                    "Rejected: authorization checkbox or exact confirmation statement "
                    "was missing or invalid."
                ),
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Authorization confirmation is mandatory before uploading or scanning an APK. "
                "Please confirm that you own the APK or have written permission and that it is a practice target."
            ),
        )

    try:
        sanitized_name, quarantine_path, verified_sha256, file_size_bytes = (
            await asyncio.to_thread(
                quarantine_apk_stream,
                file.file,
                filename,
                settings.upload_quarantine_dir,
                settings.max_apk_size_bytes,
                settings.max_uncompressed_size_bytes,
            )
        )
    except UploadValidationError as exc:
        sha256_hash = exc.sha256_hash
        if sha256_hash is None:
            sha256_hash, file_size_bytes = await asyncio.to_thread(
                _hash_upload_stream, file.file
            )
        else:
            file_size_bytes = exc.file_size_bytes or 0
        db.add(
            AuditLog(
                scan_id=None,
                action="upload_validation_failed",
                filename=Path(filename.replace("\\", "/")).name[:255] or "unknown.apk",
                sha256_hash=sha256_hash,
                user_confirmed=True,
                confirmation_statement=confirmation_text,
                details=str(exc),
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    scan = Scan(
        original_filename=Path(filename.replace("\\", "/")).name[:255],
        sanitized_filename=sanitized_name,
        quarantine_path=str(quarantine_path),
        file_size_bytes=file_size_bytes,
        sha256_hash=verified_sha256,
        status="uploaded",
        progress_stage="uploaded",
        progress_message="APK validated and saved to quarantine.",
        authorization_confirmed=True,
        confirmation_text=CONFIRMATION_STATEMENT,
    )
    db.add(scan)
    db.flush()

    db.add(
        AuditLog(
            scan_id=scan.id,
            action="upload_accepted",
            filename=sanitized_name,
            sha256_hash=verified_sha256,
            user_confirmed=True,
            confirmation_statement=scan.confirmation_text,
            details=f"Quarantined ({file_size_bytes} bytes) for static analysis only.",
        )
    )
    db.commit()
    db.refresh(scan)
    return to_scan_response(scan)


@router.post("/upload-source", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def upload_source_bundle(
    body: SourceScanRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanResponse:
    """Allow scanning AndroidManifest.xml / Gradle / Kotlin / Java files when no APK is built yet."""
    first_name = body.files[0].filename
    payload_bytes = json.dumps(
        [{"filename": item.filename, "content": item.content} for item in body.files]
    ).encode("utf-8")
    sha256_hash = compute_sha256(payload_bytes)
    confirmation_text = body.confirmation_text.strip()

    confirmation_valid = (
        body.authorization_confirmed
        and confirmation_text == CONFIRMATION_STATEMENT
    )
    if not confirmation_valid:
        db.add(
            AuditLog(
                scan_id=None,
                action="source_upload_rejected",
                filename=Path(first_name.replace("\\", "/")).name[:255] or "source_bundle",
                sha256_hash=sha256_hash,
                user_confirmed=False,
                confirmation_statement=confirmation_text or None,
                details=(
                    "Rejected: authorization checkbox or exact confirmation statement "
                    "was missing or invalid."
                ),
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization confirmation is mandatory before scanning source or manifest files.",
        )

    try:
        cleaned_items = []
        for item in body.files:
            safe_name = sanitize_filename(item.filename, required_ext="")
            cleaned_items.append({"filename": safe_name, "content": item.content})
        bundle_bytes = json.dumps(cleaned_items).encode("utf-8")
        label = cleaned_items[0]["filename"]
        sanitized_name, quarantine_path, verified_sha256 = quarantine_source_bundle(
            payload_bytes=bundle_bytes,
            label_filename=label,
            quarantine_dir=settings.upload_quarantine_dir,
        )
    except UploadValidationError as exc:
        db.add(
            AuditLog(
                scan_id=None,
                action="source_upload_validation_failed",
                filename=Path(first_name.replace("\\", "/")).name[:255] or "source_bundle",
                sha256_hash=sha256_hash,
                user_confirmed=True,
                confirmation_statement=confirmation_text,
                details=str(exc),
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    display_name = f"{sanitized_name} (source)" if len(cleaned_items) == 1 else f"{sanitized_name} (+{len(cleaned_items) - 1} files)"
    scan = Scan(
        original_filename=display_name[:255],
        sanitized_filename=display_name[:255],
        quarantine_path=str(quarantine_path),
        file_size_bytes=len(bundle_bytes),
        sha256_hash=verified_sha256,
        status="queued",
        progress_stage="queued",
        progress_message="Waiting for the static analyzer.",
        authorization_confirmed=True,
        confirmation_text=confirmation_text,
    )
    db.add(scan)
    db.flush()

    db.add(
        AuditLog(
            scan_id=scan.id,
            action="source_upload_accepted",
            filename=display_name[:255],
            sha256_hash=verified_sha256,
            user_confirmed=True,
            confirmation_statement=confirmation_text,
            details=f"Queued {len(cleaned_items)} source/manifest file(s) for static analysis without APK.",
        )
    )
    db.commit()
    db.refresh(scan)
    return to_scan_response(scan)


@router.post("/demo-practice", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def run_built_in_practice_demo(
    body: DemoPracticeRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanResponse:
    """Run a scan against the built-in synthetic practice APK when the user has no APK file."""
    apk_bytes = build_practice_apk_bytes()
    sha256_hash = compute_sha256(apk_bytes)
    confirmation_text = body.confirmation_text.strip()
    confirmation_valid = (
        body.authorization_confirmed
        and confirmation_text == CONFIRMATION_STATEMENT
    )

    if not confirmation_valid:
        db.add(
            AuditLog(
                scan_id=None,
                action="demo_upload_rejected",
                filename="practice_diva_demo.apk",
                sha256_hash=sha256_hash,
                user_confirmed=False,
                confirmation_statement=confirmation_text or None,
                details=(
                    "Rejected: authorization checkbox or exact confirmation statement "
                    "was missing or invalid for practice demo."
                ),
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization confirmation is mandatory before scanning even the practice APK.",
        )

    sanitized_name, quarantine_path, verified_sha256 = quarantine_apk(
        data=apk_bytes,
        original_filename="practice_diva_demo.apk",
        quarantine_dir=settings.upload_quarantine_dir,
        max_size_bytes=settings.max_apk_size_bytes,
        max_uncompressed_bytes=settings.max_uncompressed_size_bytes,
    )
    scan = Scan(
        original_filename="practice_diva_demo.apk",
        sanitized_filename=sanitized_name,
        quarantine_path=str(quarantine_path),
        file_size_bytes=len(apk_bytes),
        sha256_hash=verified_sha256,
        status="queued",
        progress_stage="queued",
        progress_message="Waiting for the static analyzer.",
        authorization_confirmed=True,
        confirmation_text=confirmation_text,
    )
    db.add(scan)
    db.flush()

    db.add(
        AuditLog(
            scan_id=scan.id,
            action="demo_practice_accepted",
            filename=sanitized_name,
            sha256_hash=verified_sha256,
            user_confirmed=True,
            confirmation_statement=confirmation_text,
            details="Queued built-in deliberately vulnerable practice APK demo.",
        )
    )
    db.commit()
    db.refresh(scan)
    return to_scan_response(scan)


@router.get("/demo-practice/download")
def download_practice_demo_apk() -> Response:
    """Allow students to download the synthetic practice APK for manual upload testing."""
    apk_bytes = build_practice_apk_bytes()
    return Response(
        content=apk_bytes,
        media_type="application/vnd.android.package-archive",
        headers={"Content-Disposition": 'attachment; filename="practice_diva_demo.apk"'},
    )


@router.post("/{scan_id}/start", response_model=ScanResponse)
def start_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanResponse:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    if (
        not scan.authorization_confirmed
        or scan.confirmation_text.strip() != CONFIRMATION_STATEMENT
    ):
        db.add(
            AuditLog(
                scan_id=scan.id,
                action="scan_rejected_unconfirmed",
                filename=scan.sanitized_filename,
                sha256_hash=scan.sha256_hash,
                user_confirmed=False,
                confirmation_statement=scan.confirmation_text,
                details="Blocked attempt to start scan without authorization confirmation.",
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot start scan without authorization confirmation.",
        )

    if scan.status in ("queued", "analyzing"):
        return to_scan_response(scan)

    scan.status = "queued"
    scan.progress_stage = "queued"
    scan.progress_message = "Waiting for the static analyzer."
    scan.error_message = None
    scan.completed_at = None
    db.add(
        AuditLog(
            scan_id=scan.id,
            action="scan_started",
            filename=scan.sanitized_filename,
            sha256_hash=scan.sha256_hash,
            user_confirmed=True,
            confirmation_statement=scan.confirmation_text,
            details="Scan queued for static analysis.",
        )
    )
    db.commit()
    db.refresh(scan)
    return to_scan_response(scan)


@router.get("", response_model=list[ScanResponse])
def list_scans(db: Session = Depends(get_db)) -> list[ScanResponse]:
    scans = db.execute(select(Scan).order_by(Scan.created_at.desc())).scalars().all()
    return [to_scan_response(s) for s in scans]


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanResponse:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return to_scan_response(scan)


@router.get("/{scan_id}/findings", response_model=list[FindingResponse])
def list_scan_findings(
    scan_id: str,
    severity: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[FindingResponse]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    findings = list(scan.findings)
    if severity:
        target = severity.strip().lower()
        findings = [f for f in findings if f.severity.lower() == target]

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.cvss_score, f.title))
    return [to_finding_response(f) for f in findings]


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: str, db: Session = Depends(get_db)) -> None:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    # Remove quarantined APK and generated report files safely
    q_path = Path(scan.quarantine_path)
    if q_path.exists():
        try:
            q_path.chmod(0o600)
        except OSError:
            pass
        q_path.unlink(missing_ok=True)

    for rep in scan.reports:
        Path(rep.file_path).unlink(missing_ok=True)

    db.delete(scan)
    db.commit()
