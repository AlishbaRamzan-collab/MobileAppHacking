import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.models import AuditLog, Finding, Scan
from app.security import CONFIRMATION_STATEMENT
from app.services.fallback_analyzer import analyze_apk_fallback, analyze_source_files
from app.services.mobsf_client import MobSFUnavailableError, run_mobsf_scan

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


async def execute_scan_job(
    scan_id: str,
    session_factory: sessionmaker,
    settings: Settings,
) -> None:
    """Execute static analysis for a queued scan (MobSF primary -> built-in fallback)."""
    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status != "queued":
            return
        if (
            not scan.authorization_confirmed
            or scan.confirmation_text.strip() != CONFIRMATION_STATEMENT
        ):
            claim = db.execute(
                update(Scan)
                .where(Scan.id == scan_id, Scan.status == "queued")
                .values(
                    status="failed",
                    error_message="Authorization confirmation is required before running a scan.",
                    progress_stage="failed",
                    progress_message="Authorization confirmation was missing or invalid.",
                    completed_at=_utc_now(),
                )
            )
            if claim.rowcount == 1:
                db.add(
                    AuditLog(
                        scan_id=scan.id,
                        action="scan_rejected_unconfirmed",
                        filename=scan.sanitized_filename,
                        sha256_hash=scan.sha256_hash,
                        user_confirmed=False,
                        confirmation_statement=scan.confirmation_text,
                        details="Worker blocked scan execution due to missing authorization.",
                    )
                )
                db.commit()
            return

        claim = db.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.status == "queued",
                Scan.authorization_confirmed.is_(True),
                Scan.confirmation_text == CONFIRMATION_STATEMENT,
            )
            .values(
                status="analyzing",
                progress_stage="preparing",
                progress_message="Preparing static analysis.",
                started_at=_utc_now(),
            )
        )
        if claim.rowcount != 1:
            return
        db.commit()
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        quarantine_path = Path(scan.quarantine_path)
        sanitized_filename = scan.sanitized_filename

    async def report_progress(stage: str, message: str) -> None:
        with session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is not None and scan.status == "analyzing":
                scan.progress_stage = stage
                scan.progress_message = message
                db.commit()

    try:
        mobsf_hash: str | None = None
        if quarantine_path.name.endswith(".source.json"):
            await report_progress(
                "source_analyzing", "Analyzing submitted source and configuration files."
            )
            bundle = json.loads(quarantine_path.read_text(encoding="utf-8"))
            source_pairs = [(item["filename"], item["content"]) for item in bundle]
            metadata, enriched_findings = analyze_source_files(source_pairs)
            analyzer_used = "source_static"
        else:
            try:
                if settings.mobsf_url and settings.mobsf_api_key.strip():
                    await report_progress(
                        "mobsf_preparing", "Preparing the APK for MobSF upload."
                    )
                mobsf_hash, metadata, enriched_findings = await run_mobsf_scan(
                    apk_path=quarantine_path,
                    filename=sanitized_filename,
                    mobsf_url=settings.mobsf_url,
                    api_key=settings.mobsf_api_key,
                    timeout_seconds=settings.mobsf_timeout_seconds,
                    on_progress=report_progress,
                )
                analyzer_used = "mobsf"
                # Supplement MobSF results with manifest fallback if MobSF returned empty metadata
                if not enriched_findings:
                    await report_progress(
                        "fallback_supplement",
                        "MobSF returned no supported findings; checking with the built-in analyzer.",
                    )
                    fb_meta, fb_findings = analyze_apk_fallback(quarantine_path)
                    metadata["package_name"] = metadata.get("package_name") or fb_meta.get("package_name")
                    metadata["version_name"] = metadata.get("version_name") or fb_meta.get("version_name")
                    enriched_findings = fb_findings
            except MobSFUnavailableError as exc:
                logger.info("MobSF unavailable (%s); running built-in static fallback analyzer.", exc)
                    await report_progress(
                        "fallback_analyzing",
                        "MobSF is unavailable; running the built-in static analyzer instead.",
                    )
                metadata, enriched_findings = analyze_apk_fallback(quarantine_path)
                analyzer_used = "builtin_fallback"

        with session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return

            # Clear any prior findings if re-run
            db.query(Finding).filter(Finding.scan_id == scan.id).delete()

            for item in enriched_findings:
                db.add(Finding(scan_id=scan.id, **item))

            scan.package_name = metadata.get("package_name")
            scan.version_name = metadata.get("version_name")
            scan.analyzer_used = analyzer_used
            scan.mobsf_hash = mobsf_hash
            scan.status = "completed"
            scan.progress_stage = "completed"
            scan.progress_message = (
                f"Analysis complete. {len(enriched_findings)} finding(s) recorded."
            )
            scan.completed_at = _utc_now()
            scan.error_message = None

            db.add(
                AuditLog(
                    scan_id=scan.id,
                    action="scan_completed",
                    filename=scan.sanitized_filename,
                    sha256_hash=scan.sha256_hash,
                    user_confirmed=scan.authorization_confirmed,
                    confirmation_statement=scan.confirmation_text,
                    details=f"Completed via {analyzer_used}; {len(enriched_findings)} findings recorded.",
                )
            )
            db.commit()
    except Exception as exc:
        logger.exception("Static analysis failed for scan %s", scan_id)
        with session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is not None:
                scan.status = "failed"
                scan.progress_stage = "failed"
                scan.progress_message = "Static analysis failed."
                scan.error_message = f"Static analysis failed: {exc}"
                scan.completed_at = _utc_now()
                db.add(
                    AuditLog(
                        scan_id=scan.id,
                        action="scan_failed",
                        filename=scan.sanitized_filename,
                        sha256_hash=scan.sha256_hash,
                        user_confirmed=scan.authorization_confirmed,
                        confirmation_statement=scan.confirmation_text,
                        details=str(exc),
                    )
                )
                db.commit()


async def scan_worker_loop(
    session_factory: sessionmaker,
    settings: Settings,
    stop_event: asyncio.Event,
) -> None:
    """DB-backed background job queue worker polling for queued scans."""
    while not stop_event.is_set():
        next_scan_id: str | None = None
        try:
            with session_factory() as db:
                stmt = (
                    select(Scan.id)
                    .where(Scan.status == "queued")
                    .order_by(Scan.created_at.asc())
                    .limit(1)
                )
                next_scan_id = db.execute(stmt).scalar_one_or_none()
        except Exception:
            logger.exception("Worker queue poll error")

        if next_scan_id:
            await execute_scan_job(next_scan_id, session_factory, settings)
        else:
            try:
                await asyncio.wait_for(
                    stop_event.wait(), timeout=settings.worker_poll_interval_seconds
                )
            except asyncio.TimeoutError:
                pass
