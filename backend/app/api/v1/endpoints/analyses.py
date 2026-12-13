"""Analysis upload, status, summary, traffic, and deletion endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_db
from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.schemas.analysis import (
    AnalysisListResponse,
    AnalysisMetadataOut,
    AnalysisSummaryOut,
    SampleListResponse,
)
from app.schemas.traffic import TrafficSummaryOut
from app.services import analysis_service

router = APIRouter(prefix="/analyses", tags=["analyses"])


@router.get("/samples", response_model=SampleListResponse)
def list_demo_samples() -> SampleListResponse:
    """List built-in sanitized sample captures available for demo analysis."""
    return analysis_service.list_sample_captures()


@router.post("/demo", response_model=AnalysisMetadataOut, status_code=status.HTTP_201_CREATED)
def run_demo_analysis(
    sample_name: str = Query(default="ikev1_weak_des_dh2.pcap"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AnalysisMetadataOut:
    """Run a live analysis on a built-in sanitized sample capture without uploading a file."""
    return analysis_service.run_demo_analysis(db=db, settings=settings, sample_name=sample_name)


@router.get("", response_model=AnalysisListResponse)
def list_analyses(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> AnalysisListResponse:
    """List recent analyses ordered newest first."""
    return analysis_service.list_analyses(db, limit=limit)


@router.post("", response_model=AnalysisMetadataOut, status_code=status.HTTP_201_CREATED)
async def create_analysis(
    file: UploadFile = File(...),
    label: str | None = Form(default=None),
    notes: str | None = Form(default=None),
    lab_config: str | None = Form(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AnalysisMetadataOut:
    """Upload a PCAP/PCAPNG file and run protocol & security analysis."""
    parsed_lab_config: dict[str, Any] | None = None
    if lab_config and lab_config.strip():
        try:
            loaded = json.loads(lab_config)
            if not isinstance(loaded, dict):
                raise ValueError("lab_config must be a JSON object")
            parsed_lab_config = loaded
        except Exception as exc:
            raise AppError(
                ErrorCode.VALIDATION_ERROR,
                "Invalid lab_config JSON payload; expected a JSON object.",
            ) from exc

    return await analysis_service.create_and_run_analysis(
        db=db,
        upload=file,
        settings=settings,
        label=label,
        notes=notes,
        lab_config=parsed_lab_config,
    )


@router.get("/{analysis_id}", response_model=AnalysisMetadataOut)
def get_analysis(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> AnalysisMetadataOut:
    """Read status and metadata for an analysis."""
    return analysis_service.get_analysis_metadata(db, analysis_id)


@router.get("/{analysis_id}/summary", response_model=AnalysisSummaryOut)
def get_analysis_summary(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> AnalysisSummaryOut:
    """Get protocol summary, observations, score, and ML status."""
    return analysis_service.get_analysis_summary(db, analysis_id)


@router.get("/{analysis_id}/traffic", response_model=TrafficSummaryOut)
def get_analysis_traffic(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> TrafficSummaryOut:
    """Get flow statistics, packet size stats, and timeline buckets."""
    return analysis_service.get_analysis_traffic(db, analysis_id)


@router.delete("/{analysis_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_analysis(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> Response:
    """Delete an analysis and its stored capture/report artifacts."""
    analysis_service.delete_analysis(db, analysis_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
