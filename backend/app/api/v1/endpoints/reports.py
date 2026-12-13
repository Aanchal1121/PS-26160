"""HTML report download and preview endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.services import analysis_service

router = APIRouter(prefix="/analyses", tags=["reports"])


@router.get("/{analysis_id}/report")
def get_report(
    analysis_id: str,
    download: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Serve or download the generated HTML assessment report."""
    report_path = analysis_service.get_report_file(db, analysis_id)
    headers = (
        {"Content-Disposition": f'attachment; filename="ipsec-report-{analysis_id}.html"'}
        if download
        else None
    )
    return FileResponse(
        path=str(report_path),
        media_type="text/html; charset=utf-8",
        headers=headers,
    )
