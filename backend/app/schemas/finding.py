"""Security finding schemas."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.protocol import EvidenceRef

Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["confirmed", "potential", "insufficient_evidence"]
AssessmentStatus = Literal["Observed", "Inferred", "Not Evaluated"]


class FindingOut(BaseModel):
    """Evidence-backed security finding."""

    finding_id: str
    rule_id: str
    severity: Severity
    status: FindingStatus
    assessment_status: AssessmentStatus = "Observed"
    confidence_score: float = Field(default=1.0, ge=0.0, le=1.0)
    title: str
    description: str
    recommendation: str
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    rule_version: str


class FindingsListResponse(BaseModel):
    """Response for GET /analyses/{analysis_id}/findings."""

    analysis_id: str
    total: int
    findings: list[FindingOut]
