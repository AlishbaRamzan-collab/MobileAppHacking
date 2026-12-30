from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "APK Vulnerability Scanner & Remediation Advisor"
    environment: str = "development"
    log_level: str = "INFO"

    database_url: str = "sqlite:///./data/scanner.db"
    upload_quarantine_dir: str = "./data/quarantine"
    reports_dir: str = "./data/reports"

    max_apk_size_mb: int = 100
    max_uncompressed_size_mb: int = 300

    mobsf_url: str = "http://localhost:8000"
    mobsf_api_key: str = ""
    mobsf_timeout_seconds: int = 180

    enable_llm_remediation: bool = False
    llm_api_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"

    cors_origins: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"
    worker_poll_interval_seconds: float = 0.5
    enable_background_worker: bool = True

    @property
    def max_apk_size_bytes(self) -> int:
        return self.max_apk_size_mb * 1024 * 1024

    @property
    def max_uncompressed_size_bytes(self) -> int:
        return self.max_uncompressed_size_mb * 1024 * 1024

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def ensure_directories(self) -> None:
        Path(self.upload_quarantine_dir).mkdir(parents=True, exist_ok=True)
        Path(self.reports_dir).mkdir(parents=True, exist_ok=True)
        if self.database_url.startswith("sqlite:///"):
            db_path = self.database_url.replace("sqlite:///", "", 1)
            if db_path != ":memory:":
                Path(db_path).parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
