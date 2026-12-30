from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.models import Finding
from app.routers.scans import to_finding_response
from app.schemas import FindingResponse, LLMRemediationRequest, LLMRemediationResponse
from app.services.remediation import generate_llm_remediation

router = APIRouter(prefix="/api/findings", tags=["findings"])


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: str, db: Session = Depends(get_db)) -> FindingResponse:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return to_finding_response(finding)


@router.post("/{finding_id}/llm-remediate", response_model=LLMRemediationResponse)
async def llm_remediate_finding(
    finding_id: str,
    body: LLMRemediationRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LLMRemediationResponse:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    enabled, suggestion = await generate_llm_remediation(
        settings=settings,
        finding_title=finding.title,
        category=finding.category,
        cwe_id=finding.cwe_id,
        code_snippet=body.code_snippet,
    )
    if enabled:
        finding.llm_suggestion = suggestion
        db.commit()

    return LLMRemediationResponse(
        finding_id=finding.id,
        enabled=enabled,
        suggestion=suggestion,
    )
