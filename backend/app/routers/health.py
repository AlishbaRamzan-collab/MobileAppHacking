from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.schemas import HealthResponse
from app.security import CONFIRMATION_STATEMENT
from app.services.mobsf_client import check_mobsf_health

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health_check(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    mobsf_ok = await check_mobsf_health(settings.mobsf_url, settings.mobsf_api_key)
    return HealthResponse(
        status="ok" if db_status == "ok" else "degraded",
        database=db_status,
        mobsf_available=mobsf_ok,
        llm_remediation_enabled=settings.enable_llm_remediation and bool(settings.llm_api_key.strip()),
        confirmation_statement=CONFIRMATION_STATEMENT,
    )
