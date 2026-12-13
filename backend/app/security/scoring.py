"""Transparent rule-based security scoring and evidence coverage calculation."""

from __future__ import annotations

from collections import defaultdict

from app.schemas.analysis import RiskLevel, ScoreBreakdownItem, ScoreStatus, SecurityScoreOut
from app.schemas.finding import FindingOut
from app.schemas.protocol import ProtocolObservationOut
from app.security.policy import DEFAULT_POLICY, SecurityPolicy


def compute_security_score(
    findings: list[FindingOut],
    observations: list[ProtocolObservationOut],
    policy: SecurityPolicy = DEFAULT_POLICY,
) -> SecurityScoreOut:
    """Compute a 0-100 score, risk band, and evidence coverage without penalizing unknowns."""
    obs_map = {o.field: o for o in observations}
    total_key = len(policy.key_evidence_fields)
    known_key = sum(
        1
        for field in policy.key_evidence_fields
        if field in obs_map and obs_map[field].status in ("observed", "configured")
    )
    evidence_coverage = round(known_key / total_key, 2) if total_key > 0 else 0.0

    rule_penalties_used: dict[str, int] = defaultdict(int)
    penalties: list[ScoreBreakdownItem] = []
    total_penalty = 0

    for finding in findings:
        if finding.status == "insufficient_evidence":
            # Unknown evidence must never subtract points.
            continue

        base_penalty = policy.severity_penalties.get(finding.severity, 0)
        if finding.status == "potential":
            raw_penalty = int(round(base_penalty * policy.potential_multiplier))
        else:
            raw_penalty = base_penalty

        remaining_rule_cap = max(0, policy.max_penalty_per_rule - rule_penalties_used[finding.rule_id])
        remaining_total_cap = max(0, policy.max_total_penalty - total_penalty)
        applied = min(raw_penalty, remaining_rule_cap, remaining_total_cap)

        if applied > 0:
            rule_penalties_used[finding.rule_id] += applied
            total_penalty += applied
            penalties.append(
                ScoreBreakdownItem(
                    rule_id=finding.rule_id,
                    finding_id=finding.finding_id,
                    severity=finding.severity,
                    status=finding.status,
                    penalty_applied=applied,
                )
            )

    score = max(0, min(100, 100 - total_penalty))
    score_status: ScoreStatus = (
        "complete" if evidence_coverage >= policy.provisional_coverage_threshold else "provisional"
    )
    risk_level = _determine_risk_level(score, findings)

    if score_status == "provisional":
        coverage_note = (
            f"Provisional score: {known_key} of {total_key} key security properties were verified "
            f"({int(evidence_coverage * 100)}% coverage). A high provisional score does not prove the VPN is secure."
        )
    else:
        coverage_note = (
            f"Evidence coverage is {int(evidence_coverage * 100)}% ({known_key} of {total_key} key properties verified). "
            "Score reflects observable rule checks only and is not a formal certification."
        )

    return SecurityScoreOut(
        score=score,
        max_score=100,
        risk_level=risk_level,
        score_status=score_status,
        evidence_coverage=evidence_coverage,
        coverage_note=coverage_note,
        methodology_version=policy.methodology_version,
        penalties=penalties,
    )


def _determine_risk_level(score: int, findings: list[FindingOut]) -> RiskLevel:
    confirmed_severities = {f.severity for f in findings if f.status == "confirmed"}
    if score < 40 or "critical" in confirmed_severities:
        return "critical"
    if score < 65 or "high" in confirmed_severities:
        return "high"
    if score < 85 or "medium" in confirmed_severities:
        return "medium"
    return "low"
