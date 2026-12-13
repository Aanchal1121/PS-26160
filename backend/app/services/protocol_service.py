"""Protocol and flow analysis coordination service."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.analyzer.evidence import extract_protocol_observations
from app.analyzer.flow_features import compute_traffic_summary
from app.analyzer.normalizer import parse_capture
from app.analyzer.parser_base import ParsedCapture
from app.core.config import Settings
from app.schemas.protocol import ProtocolObservationOut


@dataclass
class ProtocolAnalysisResult:
    """Normalized capture, traffic summary, and provenance-backed observations."""

    parsed: ParsedCapture
    traffic_summary: dict[str, Any]
    observations: list[ProtocolObservationOut]


def run_protocol_analysis(
    capture_path: Path,
    analysis_id: str,
    settings: Settings,
    lab_config: dict[str, Any] | None = None,
) -> ProtocolAnalysisResult:
    """Parse capture and extract normalized flow stats and observations."""
    parsed = parse_capture(capture_path, settings)
    traffic_summary = compute_traffic_summary(parsed, analysis_id)
    observations = extract_protocol_observations(parsed, lab_config=lab_config)
    return ProtocolAnalysisResult(
        parsed=parsed,
        traffic_summary=traffic_summary,
        observations=observations,
    )
