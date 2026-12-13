"""Security rule summarizing unknown/unverified properties and coverage gaps."""

from __future__ import annotations

from app.schemas.finding import FindingOut
from app.security.rules import RuleContext


def evaluate_completeness_rules(ctx: RuleContext) -> list[FindingOut]:
    """Emit an informational coverage summary listing unverified security fields."""
    unknown_fields = [
        field
        for field in ctx.policy.key_evidence_fields
        if not ctx.has_known(field)
    ]
    if not unknown_fields:
        return []

    return [
        FindingOut(
            finding_id="COV-UNKNOWN-FIELDS",
            rule_id="COV-001",
            severity="info",
            status="insufficient_evidence",
            title=f"{len(unknown_fields)} key security property/properties could not be verified",
            description=(
                "The following security properties remained unknown due to encrypted or missing handshake/config "
                f"evidence: {', '.join(unknown_fields)}. Missing values are not penalized and do not imply security."
            ),
            recommendation="Capture initial IKE negotiation from session start or attach authorized peer configuration metadata.",
            evidence_refs=[],
            rule_version=ctx.policy.rule_version,
        )
    ]
