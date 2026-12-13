"""Health check endpoint reporting parser and ML availability."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.analyzer.normalizer import select_parser
from app.analyzer.scapy_parser import ScapyCaptureParser
from app.analyzer.tshark_parser import TsharkCaptureParser
from app.api.deps import get_app_settings
from app.core.config import Settings
from app.schemas.analysis import HealthResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse, tags=["health"])
def health_check(settings: Settings = Depends(get_app_settings)) -> HealthResponse:
    """Return API status and availability of parsers and optional ML model."""
    tshark_ok = TsharkCaptureParser(settings.tshark_path).is_available()
    scapy_ok = ScapyCaptureParser().is_available()
    ml_ok = bool(settings.ml_enabled and settings.ml_model_path.is_file())
    active_parser = select_parser(settings)
    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        parser_backend=active_parser.version(),
        tshark_available=tshark_ok,
        scapy_available=scapy_ok,
        ml_model_available=ml_ok,
        details={
            "max_upload_size_mb": settings.max_upload_size_bytes // (1024 * 1024),
            "allowed_extensions": list(settings.allowed_extensions),
        },
    )
