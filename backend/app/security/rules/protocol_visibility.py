"""Security rules evaluating protocol visibility and non-IPsec traffic indicators."""

from __future__ import annotations

from app.schemas.finding import FindingOut
from app.security.rules import RuleContext


def evaluate_protocol_visibility_rules(ctx: RuleContext) -> list[FindingOut]:
    """Check presence of IKE, ESP, AH, and unexpected cleartext/non-IPsec traffic."""
    findings: list[FindingOut] = []
    rule_ver = ctx.policy.rule_version

    esp_present = bool(ctx.obs("ipsec.esp_present") and ctx.obs("ipsec.esp_present").value)
    ah_present = bool(ctx.obs("ipsec.ah_present") and ctx.obs("ipsec.ah_present").value)
    ike_present = ctx.has_known("ike.version")

    if not ike_present and not esp_present and not ah_present:
        findings.append(
            FindingOut(
                finding_id="VIS-NO-IPSEC",
                rule_id="VIS-001",
                severity="high",
                status="confirmed",
                title="No IPsec or IKE protocol traffic observed in capture",
                description=(
                    "The uploaded capture contains no recognizable IKE (UDP 500/4500), ESP (proto 50), "
                    "or AH (proto 51) packets."
                ),
                recommendation="Verify the capture was taken on the correct VPN interface and filter.",
                evidence_refs=[],
                rule_version=rule_ver,
            )
        )
        return findings

    if ah_present and not esp_present:
        findings.append(
            FindingOut(
                finding_id="VIS-AH-NO-ENCR",
                rule_id="VIS-002",
                severity="medium",
                status="confirmed",
                title="Authentication Header (AH) observed without ESP encryption",
                description=(
                    "IPsec AH provides data origin authentication and integrity, but does NOT encrypt "
                    "packet payloads; inner traffic remains readable in cleartext."
                ),
                recommendation="Use ESP with AEAD (or ESP encryption + integrity) when confidentiality is required.",
                evidence_refs=ctx.evidence_for("ipsec.ah_present"),
                rule_version=rule_ver,
            )
        )

    non_ipsec_obs = ctx.obs("capture.non_ipsec_traffic_present")
    if non_ipsec_obs and isinstance(non_ipsec_obs.value, dict) and non_ipsec_obs.value.get("present"):
        protos = non_ipsec_obs.value.get("protocols", [])
        count = non_ipsec_obs.value.get("packet_count", 0)
        findings.append(
            FindingOut(
                finding_id="VIS-NON-IPSEC-TRAFFIC",
                rule_id="VIS-003",
                severity="medium",
                status="potential",
                title=f"Non-IPsec traffic observed alongside VPN flows ({count} packet(s))",
                description=(
                    f"Protocols {protos} were observed outside IKE/ESP/AH encapsulation. Depending on capture "
                    "vantage point, this may be expected outer/local traffic or traffic bypassing the VPN tunnel."
                ),
                recommendation=(
                    "Review endpoint routing/SPD policies and capture placement to confirm sensitive flows "
                    "are not leaking outside IPsec."
                ),
                evidence_refs=non_ipsec_obs.evidence,
                rule_version=rule_ver,
            )
        )

    return findings
