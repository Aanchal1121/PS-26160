"""Protocol observation and evidence schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ObservationStatus = Literal["observed", "configured", "inferred", "unknown", "not_applicable"]
EvidenceSource = Literal["pcap", "ike_parse", "lab_config", "rule", "ml_model"]


class EvidenceRef(BaseModel):
    """Reference linking a claim or observation to a specific capture frame or source."""

    frame_number: int | None = None
    timestamp: str | None = None
    description: str


class ProtocolObservationOut(BaseModel):
    """Normalized protocol observation returned by the API."""

    field: str
    value: Any = None
    status: ObservationStatus
    source: EvidenceSource
    evidence: list[EvidenceRef] = Field(default_factory=list)
