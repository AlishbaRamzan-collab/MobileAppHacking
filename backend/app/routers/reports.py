import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.models import AuditLog, GeneratedReport, Scan
from app.schemas import ReportRequest, ReportResponse
from app.services.report_generator import write_markdown_report, write_pdf_report

router = APIRouter(prefix="/api/scans/{scan_id}/reports", tags=["reports"])


@router.post("", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def generate_report(
    scan_id: str,
    body: ReportRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ReportResponse:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if scan.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reports can only be generated after the scan completes.",
        )

    reports_dir = Path(settings.reports_dir).resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)
    findings = list(scan.findings)
    preview_md: str | None = None
    report_id = str(uuid.uuid4())

    if body.format == "markdown":
        out_path = reports_dir / f"report_{scan.id}_{report_id}.md"
        _, preview_md = write_markdown_report(scan, findings, out_path)
    else:
        out_path = reports_dir / f"report_{scan.id}_{report_id}.pdf"
        write_pdf_report(scan, findings, out_path)

    report = GeneratedReport(
        id=report_id,
        scan_id=scan.id,
        format=body.format,
        file_path=str(out_path),
        file_size_bytes=out_path.stat().st_size,
    )
    db.add(report)
    db.add(
        AuditLog(
            scan_id=scan.id,
            action="report_exported",
            filename=scan.sanitized_filename,
            sha256_hash=scan.sha256_hash,
            user_confirmed=scan.authorization_confirmed,
            confirmation_statement=scan.confirmation_text,
            details=f"Generated {body.format} report ({report.file_size_bytes} bytes).",
        )
    )
    db.commit()
    db.refresh(report)

    return ReportResponse(
        id=report.id,
        scan_id=report.scan_id,
        format=report.format,
        file_size_bytes=report.file_size_bytes,
        created_at=report.created_at,
        preview_markdown=preview_md,
    )


@router.get("", response_model=list[ReportResponse])
def list_reports(scan_id: str, db: Session = Depends(get_db)) -> list[ReportResponse]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    rows = (
        db.execute(
            select(GeneratedReport)
            .where(GeneratedReport.scan_id == scan_id)
            .order_by(GeneratedReport.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [
        ReportResponse(
            id=r.id,
            scan_id=r.scan_id,
            format=r.format,
            file_size_bytes=r.file_size_bytes,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.get("/{report_id}/download")
def download_report(
    scan_id: str,
    report_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> FileResponse:
    report = db.get(GeneratedReport, report_id)
    if report is None or report.scan_id != scan_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    reports_dir = Path(settings.reports_dir).resolve()
    target_path = Path(report.file_path).resolve()
    if reports_dir not in target_path.parents or not target_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file missing.")

    ext = "md" if report.format == "markdown" else "pdf"
    media_type = "text/markdown; charset=utf-8" if report.format == "markdown" else "application/pdf"
    return FileResponse(
        path=target_path,
        media_type=media_type,
        filename=f"apk_security_report_{scan_id[:8]}.{ext}",
    )
