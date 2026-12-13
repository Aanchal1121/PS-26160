"""Security rules evaluating SA lifetime thresholds when available."""

from __future__ import annotations

from app.schemas.finding import FindingOut
from app.security.rules import RuleContext


def evaluate_sa_lifetime_rules(ctx: RuleContext) -> list[FindingOut]:
    """Check negotiated or configured SA lifetimes against policy limits."""
    rule_ver = ctx.policy.rule_version
    vals = ctx.as_list("ike.sa_lifetime_seconds")
    refs = ctx.evidence_for("ike.sa_lifetime_seconds")

    if not vals:
        return [
            FindingOut(
                finding_id="LIFE-UNKNOWN",
                rule_id="LIFE-001",
                severity="info",
                status="insufficient_evidence",
                title="SA lifetime settings could not be verified",
                description=(
                    "IKEv2 does not transmit SA lifetimes in negotiation payloads and no IKEv1 lifetime "
                    "attribute or lab configuration was available."
                ),
                recommendation="Confirm peer rekey intervals in gateway configuration (recommended <= 24h for IKE SA).",
                evidence_refs=refs,
                rule_version=rule_ver,
            )
        ]

    findings: list[FindingOut] = []
    for raw_val in vals:
        try:
            seconds = int(raw_val)
        except (TypeError, ValueError):
            continue
        if seconds > ctx.policy.max_sa_lifetime_seconds:
            findings.append(
                FindingOut(
                    finding_id="LIFE-EXCESSIVE",
                    rule_id="LIFE-001",
                    severity="medium",
                    status="confirmed",
                    title=f"Excessive SA lifetime configured/observed ({seconds}s)",
                    description=(
                        f"SA lifetime of {seconds}s exceeds the policy maximum of "
                        f"{ctx.policy.max_sa_lifetime_seconds}s, delaying key rotation."
                    ),
                    recommendation=f"Reduce SA lifetime to {ctx.policy.max_sa_lifetime_seconds}s or less.",
                    evidence_refs=refs,
                    rule_version=rule_ver,
                )
            )
        elif seconds < ctx.policy.min_sa_lifetime_seconds:
            findings.append(
                FindingOut(
                    finding_id="LIFE-TOO-SHORT",
                    rule_id="LIFE-001",
                    severity="low",
                    status="confirmed",
                    title=f"Very short SA lifetime configured/observed ({seconds}s)",
                    description=(
                        f"SA lifetime of {seconds}s is below {ctx.policy.min_sa_lifetime_seconds}s, which may "
                        "cause excessive rekey overhead."
                    ),
                    recommendation="Verify rekey frequency is intentional and does not disrupt traffic.",
                    evidence_refs=refs,
                    rule_version=rule_ver,
                )
            )
    return findings
