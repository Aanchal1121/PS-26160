"""Security rules, scoring, and optional ML assessment service."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core.config import Settings
from app.ml.predict import predict_traffic_pattern
from app.schemas.analysis import MLResultOut, SecurityScoreOut
from app.schemas.finding import FindingOut
from app.security.engine import run_security_rules
from app.security.scoring import compute_security_score
from app.services.protocol_service import ProtocolAnalysisResult


@dataclass
class AssessmentResult:
    """Combined deterministic rule findings, score, and optional ML prediction."""

    findings: list[FindingOut]
    security_score: SecurityScoreOut
    ml_result: MLResultOut
    ml_metrics: dict[str, Any] | None


def run_assessment(protocol_result: ProtocolAnalysisResult, settings: Settings) -> AssessmentResult:
    """Evaluate security rules, calculate score, and run optional ML traffic classifier."""
    findings = run_security_rules(
        parsed=protocol_result.parsed,
        observations=protocol_result.observations,
        traffic_summary=protocol_result.traffic_summary,
    )
    security_score = compute_security_score(
        findings=findings,
        observations=protocol_result.observations,
    )
    ml_result, ml_metrics = predict_traffic_pattern(protocol_result.parsed, settings)
    return AssessmentResult(
        findings=findings,
        security_score=security_score,
        ml_result=ml_result,
        ml_metrics=ml_metrics,
    )
