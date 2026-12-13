"""Findings endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.schemas.finding import FindingsListResponse
from app.services import analysis_service

router = APIRouter(prefix="/analyses", tags=["findings"])


@router.get("/{analysis_id}/findings", response_model=FindingsListResponse)
def get_findings(
    analysis_id: str,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> FindingsListResponse:
    """List security findings for an analysis with optional severity/status filters."""
    return analysis_service.get_analysis_findings(
        db=db,
        analysis_id=analysis_id,
        severity=severity,
        status_filter=status,
    )
