from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.database import Base, build_engine, get_db
from app.main import create_app
from app.services.practice_fixture import build_practice_apk_bytes  # noqa: F401


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_scanner.db"
    quarantine_dir = tmp_path / "quarantine"
    reports_dir = tmp_path / "reports"

    settings = Settings(
        database_url=f"sqlite:///{db_file}",
        upload_quarantine_dir=str(quarantine_dir),
        reports_dir=str(reports_dir),
        max_apk_size_mb=10,
        max_uncompressed_size_mb=20,
        mobsf_url="http://127.0.0.1:59999",  # unreachable by default -> deterministic fallback
        mobsf_api_key="",
        enable_llm_remediation=False,
        enable_background_worker=False,
    )
    settings.ensure_directories()

    engine = build_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
    )

    monkeypatch.setattr("app.config.get_settings", lambda: settings)
    monkeypatch.setattr("app.main.get_settings", lambda: settings)
    monkeypatch.setattr("app.routers.health.get_settings", lambda: settings)
    monkeypatch.setattr("app.routers.scans.get_settings", lambda: settings)
    monkeypatch.setattr("app.routers.remediation.get_settings", lambda: settings)
    monkeypatch.setattr("app.routers.reports.get_settings", lambda: settings)
    monkeypatch.setattr("app.main.init_db", lambda: Base.metadata.create_all(bind=engine))

    app = create_app()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield {
            "client": client,
            "settings": settings,
            "session_factory": TestingSessionLocal,
            "tmp_path": tmp_path,
        }

    engine.dispose()
