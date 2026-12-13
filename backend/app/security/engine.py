"""Deterministic security rule engine orchestrating all rule modules."""

from __future__ import annotations

from typing import Any

from app.analyzer.parser_base import ParsedCapture
from app.schemas.finding import FindingOut
from app.schemas.protocol import ProtocolObservationOut
from app.security.policy import DEFAULT_POLICY, SecurityPolicy
from app.security.rules import RuleContext
from app.security.rules.algorithms import evaluate_algorithm_rules
from app.security.rules.configuration_completeness import evaluate_completeness_rules
from app.security.rules.key_exchange import evaluate_key_exchange_rules
from app.security.rules.metadata_exposure import evaluate_metadata_exposure_rules
from app.security.rules.protocol_visibility import evaluate_protocol_visibility_rules
from app.security.rules.replay_protection import evaluate_replay_protection_rules
from app.security.rules.sa_lifetime import evaluate_sa_lifetime_rules

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_ORDER = {"confirmed": 0, "potential": 1, "insufficient_evidence": 2}


def run_security_rules(
    parsed: ParsedCapture,
    observations: list[ProtocolObservationOut],
    traffic_summary: dict[str, Any],
    policy: SecurityPolicy = DEFAULT_POLICY,
) -> list[FindingOut]:
    """Run all configured security checks deterministically and return sorted findings."""
    obs_map = {obs.field: obs for obs in observations}
    ctx = RuleContext(
        parsed=parsed,
        observations=obs_map,
        traffic_summary=traffic_summary,
        policy=policy,
    )

    evaluators = (
        evaluate_algorithm_rules,
        evaluate_key_exchange_rules,
        evaluate_sa_lifetime_rules,
        evaluate_replay_protection_rules,
        evaluate_protocol_visibility_rules,
        evaluate_metadata_exposure_rules,
        evaluate_completeness_rules,
    )

    findings: list[FindingOut] = []
    for evaluator in evaluators:
        findings.extend(evaluator(ctx))

    normalized: list[FindingOut] = []
    for finding in findings:
        basis, confidence = _derive_assessment_basis(finding)
        normalized.append(
            finding.model_copy(
                update={
                    "assessment_status": basis,
                    "confidence_score": confidence,
                }
            )
        )

    normalized.sort(
        key=lambda f: (
            STATUS_ORDER.get(f.status, 9),
            SEVERITY_ORDER.get(f.severity, 9),
            f.rule_id,
            f.finding_id,
        )
    )
    return normalized


def _derive_assessment_basis(finding: FindingOut) -> tuple[str, float]:
    if finding.status == "insufficient_evidence":
        return "Not Evaluated", 0.0
    if finding.status == "potential":
        return "Inferred", 0.70 if finding.evidence_refs else 0.55
    # Confirmed finding backed by direct capture or config observation
    return "Observed", 0.95 if finding.evidence_refs else 0.85
