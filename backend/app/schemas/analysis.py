"""Analysis job, summary, health, and ML output schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.protocol import ProtocolObservationOut

JobStatus = Literal["queued", "running", "completed", "failed"]
RiskLevel = Literal["low", "medium", "high", "critical"]
ScoreStatus = Literal["complete", "provisional"]


class CaptureOverviewOut(BaseModel):
    """High-level packet counts from capture parsing."""

    packet_count: int
    total_bytes: int
    duration_seconds: float
    ip_versions: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    destination_ips: list[str] = Field(default_factory=list)
    ike_packets: int
    esp_packets: int
    ah_packets: int
    other_packets: int = 0


class ScoreBreakdownItem(BaseModel):
    """Single rule penalty applied to the security score."""

    rule_id: str
    finding_id: str
    severity: str
    status: str
    penalty_applied: int


class SecurityScoreOut(BaseModel):
    """Transparent security score and coverage summary."""

    score: int
    max_score: int = 100
    risk_level: RiskLevel
    score_status: ScoreStatus
    evidence_coverage: float
    coverage_note: str
    methodology_version: str
    penalties: list[ScoreBreakdownItem] = Field(default_factory=list)


class MLResultOut(BaseModel):
    """Optional ML traffic-pattern classifier result, separate from security score."""

    available: bool
    reason: str | None = None
    predicted_class: str | None = None
    confidence: float | None = None
    probabilities: dict[str, float] = Field(default_factory=dict)
    model_name: str | None = None
    model_version: str | None = None
    supported_classes: list[str] = Field(default_factory=list)
    low_confidence_warning: bool = False
    limitations: str | None = None


class AnalysisMetadataOut(BaseModel):
    """Metadata returned by POST /analyses, GET /analyses/{id}, and GET /analyses."""

    analysis_id: str
    original_filename: str
    label: str | None = None
    notes: str | None = None
    file_size: int
    sha256: str
    status: JobStatus
    created_at: datetime
    completed_at: datetime | None = None
    parser_version: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    score: int | None = None
    risk_level: str | None = None
    score_status: str | None = None
    evidence_coverage: float | None = None
    report_ready: bool = False


class AnalysisListResponse(BaseModel):
    """List of analyses for the Overview dashboard."""

    total: int
    analyses: list[AnalysisMetadataOut]


class AnalysisSummaryOut(BaseModel):
    """Detailed protocol summary, observations, score, and ML status."""

    analysis_id: str
    original_filename: str
    label: str | None = None
    status: JobStatus
    created_at: datetime
    completed_at: datetime | None = None
    parser_version: str | None = None
    capture: CaptureOverviewOut
    security: SecurityScoreOut
    observations: list[ProtocolObservationOut] = Field(default_factory=list)
    findings_counts: dict[str, int] = Field(default_factory=dict)
    ml: MLResultOut


class HealthResponse(BaseModel):
    """API health and parser/ML availability check."""

    status: str
    app_name: str
    api_version: str = "v1"
    parser_backend: str
    tshark_available: bool
    scapy_available: bool
    ml_model_available: bool
    details: dict[str, Any] = Field(default_factory=dict)


class SampleCaptureOut(BaseModel):
    """Built-in sanitized sample capture available for demo runs."""

    filename: str
    title: str
    description: str
    file_size: int


class SampleListResponse(BaseModel):
    """Available demo sample captures."""

    samples: list[SampleCaptureOut]
