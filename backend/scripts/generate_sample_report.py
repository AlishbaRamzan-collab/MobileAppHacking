"""Generate sample practice APK and sample Markdown/PDF reports."""

import argparse
import asyncio
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings  # noqa: E402
from app.database import Base, build_engine  # noqa: E402
from app.models import Finding, Scan  # noqa: E402
from app.queue import execute_scan_job  # noqa: E402
from app.security import CONFIRMATION_STATEMENT, quarantine_apk  # noqa: E402
from app.services.practice_fixture import build_practice_apk_bytes  # noqa: E402
from app.services.report_generator import write_markdown_report, write_pdf_report  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402


async def generate(write_apk_path: Path | None = None) -> None:
    apk_bytes = build_practice_apk_bytes()
    if write_apk_path:
        write_apk_path.parent.mkdir(parents=True, exist_ok=True)
        write_apk_path.write_bytes(apk_bytes)
        print(f"Wrote sample practice APK: {write_apk_path}")

    sample_dir = REPO_ROOT / "sample_reports"
    sample_dir.mkdir(parents=True, exist_ok=True)

    work_dir = BACKEND_DIR / ".sample_gen_tmp"
    work_dir.mkdir(parents=True, exist_ok=True)

    settings = Settings(
        database_url=f"sqlite:///{work_dir / 'sample.db'}",
        upload_quarantine_dir=str(work_dir / "quarantine"),
        reports_dir=str(sample_dir),
        mobsf_api_key="",
        enable_background_worker=False,
    )
    settings.ensure_directories()

    engine = build_engine(settings.database_url)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    sanitized, q_path, sha256 = quarantine_apk(
        data=apk_bytes,
        original_filename="practice_diva_demo.apk",
        quarantine_dir=settings.upload_quarantine_dir,
        max_size_bytes=settings.max_apk_size_bytes,
        max_uncompressed_bytes=settings.max_uncompressed_size_bytes,
    )

    with SessionLocal() as db:
        scan = Scan(
            original_filename="practice_diva_demo.apk",
            sanitized_filename=sanitized,
            quarantine_path=str(q_path),
            file_size_bytes=len(apk_bytes),
            sha256_hash=sha256,
            status="queued",
            authorization_confirmed=True,
            confirmation_text=CONFIRMATION_STATEMENT,
        )
        db.add(scan)
        db.commit()
        scan_id = scan.id

    await execute_scan_job(scan_id, SessionLocal, settings)

    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
        md_path = sample_dir / "sample_practice_apk_report.md"
        pdf_path = sample_dir / "sample_practice_apk_report.pdf"
        write_markdown_report(scan, findings, md_path)
        write_pdf_report(scan, findings, pdf_path)
        print(f"Generated sample reports ({len(findings)} findings):")
        print(f"  - {md_path}")
        print(f"  - {pdf_path}")

    engine.dispose()
    import shutil
    shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-apk", type=Path, default=None)
    args = parser.parse_args()
    asyncio.run(generate(args.write_apk))
