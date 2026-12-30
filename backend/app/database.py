from collections.abc import Generator
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Base SQLAlchemy declarative class."""


def build_engine(database_url: str):
    connect_args = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    return create_engine(database_url, connect_args=connect_args, future=True)


settings = get_settings()
settings.ensure_directories()
engine = build_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def init_db(target_engine=None) -> None:
    """Create tables and add backward-compatible scan progress columns."""
    from app import models  # noqa: F401

    db_engine = target_engine or engine
    Base.metadata.create_all(bind=db_engine)
    scan_columns = {
        column["name"] for column in inspect(db_engine).get_columns("scans")
    }
    with db_engine.begin() as connection:
        if "progress_stage" not in scan_columns:
            connection.execute(
                text("ALTER TABLE scans ADD COLUMN progress_stage VARCHAR(40)")
            )
        if "progress_message" not in scan_columns:
            connection.execute(
                text("ALTER TABLE scans ADD COLUMN progress_message TEXT")
            )


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
