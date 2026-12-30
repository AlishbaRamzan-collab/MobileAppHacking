from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class SeverityCounts(BaseModel):
    Critical: int = 0
    High: int = 0
    Medium: int = 0
    Low: int = 0
    Info: int = 0
    total: int = 0


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    original_filename: str
    sanitized_filename: str
    file_size_bytes: int
    sha256_hash: str
    package_name: str | None = None
    version_name: str | None = None
    status: str
    progress_stage: str | None = None
    progress_message: str | None = None
    analyzer_used: str | None = None
    authorization_confirmed: bool
    confirmation_text: str
    error_message: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    category: str
    title: str
    severity: str
    cvss_score: float
    cwe_id: str
    masvs_id: str
    file_path: str | None = None
    line_number: int | None = None
    evidence: str
    description: str
    remediation_summary: str
    remediation_why: str
    remediation_steps: list[str]
    code_example: str | None = None
    llm_suggestion: str | None = None
    created_at: datetime


class ReportRequest(BaseModel):
    format: Literal["markdown", "pdf"] = "markdown"


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    format: str
    file_size_bytes: int
    created_at: datetime
    preview_markdown: str | None = None


class LLMRemediationRequest(BaseModel):
    code_snippet: str = Field(..., min_length=1, max_length=6000)


class LLMRemediationResponse(BaseModel):
    finding_id: str
    enabled: bool
    suggestion: str


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str | None = None
    action: str
    filename: str
    sha256_hash: str
    user_confirmed: bool
    confirmation_statement: str | None = None
    details: str | None = None
    created_at: datetime


class SourceFileItem(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    content: str = Field(..., min_length=1, max_length=1_000_000)


class SourceScanRequest(BaseModel):
    files: list[SourceFileItem] = Field(..., min_length=1, max_length=10)
    authorization_confirmed: bool = False
    confirmation_text: str = ""


class DemoPracticeRequest(BaseModel):
    authorization_confirmed: bool = False
    confirmation_text: str = ""


class HealthResponse(BaseModel):
    status: str
    database: str
    mobsf_available: bool
    llm_remediation_enabled: bool
    confirmation_statement: str
