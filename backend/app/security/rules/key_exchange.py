"""Security rules evaluating IKE version, exchange modes, DH groups, and PFS."""

from __future__ import annotations

from app.schemas.finding import FindingOut
from app.security.rules import RuleContext


def evaluate_key_exchange_rules(ctx: RuleContext) -> list[FindingOut]:
    """Evaluate IKE version, aggressive mode, DH group strength, and PFS."""
    findings: list[FindingOut] = []
    rule_ver = ctx.policy.rule_version

    ike_versions = [str(v) for v in ctx.as_list("ike.version")]
    ike_refs = ctx.evidence_for("ike.version")
    if "IKEv1" in ike_versions:
        findings.append(
            FindingOut(
                finding_id="KEX-IKEV1-LEGACY",
                rule_id="KEX-001",
                severity="medium",
                status="confirmed",
                title="Legacy IKEv1 protocol observed",
                description=(
                    "IKEv1 is deprecated in favor of IKEv2 (RFC 7296), which provides stronger security "
                    "guarantees, DoS resistance, and simplified negotiation."
                ),
                recommendation="Migrate peers to IKEv2 with modern cipher suites.",
                evidence_refs=ike_refs,
                rule_version=rule_ver,
            )
        )

    exchanges = [str(v) for v in ctx.as_list("ike.exchange_types")]
    ex_refs = ctx.evidence_for("ike.exchange_types")
    if any("Aggressive" in ex for ex in exchanges):
        findings.append(
            FindingOut(
                finding_id="KEX-IKEV1-AGGRESSIVE",
                rule_id="KEX-002",
                severity="high",
                status="confirmed",
                title="IKEv1 Aggressive Mode exchange observed",
                description=(
                    "IKEv1 Aggressive Mode transmits identity payloads and authentication hashes in "
                    "unencrypted messages, enabling offline pre-shared key dictionary attacks."
                ),
                recommendation="Disable IKEv1 Aggressive Mode and migrate to IKEv2 (or at minimum Main Mode with certificates).",
                evidence_refs=ex_refs,
                rule_version=rule_ver,
            )
        )

    dh_vals = [str(v).upper() for v in ctx.as_list("ike.dh_group")]
    dh_refs = ctx.evidence_for("ike.dh_group")
    if not dh_vals:
        findings.append(
            FindingOut(
                finding_id="KEX-DH-UNKNOWN",
                rule_id="KEX-003",
                severity="info",
                status="insufficient_evidence",
                title="Diffie-Hellman key exchange group could not be verified",
                description="No unencrypted IKE SA/KE payload or lab config exposed the negotiated DH group.",
                recommendation="Capture initial IKE negotiation or provide lab configuration to verify DH group >= 14.",
                evidence_refs=dh_refs,
                rule_version=rule_ver,
            )
        )
    else:
        for val in dh_vals:
            if any(tok in val for tok in ctx.policy.weak_dh_tokens) or val in ("GROUP 1", "GROUP 2", "GROUP 5"):
                sev = "critical" if ("768" in val or "(GROUP 1)" in val or val in ("GROUP 1", "NONE")) else "high"
                findings.append(
                    FindingOut(
                        finding_id="KEX-DH-WEAK",
                        rule_id="KEX-003",
                        severity=sev,
                        status="confirmed",
                        title=f"Weak Diffie-Hellman group observed ({val})",
                        description=(
                            f"DH group '{val}' uses insufficient key exchange size (< 2048-bit MODP) and is "
                            "vulnerable to precomputation or discrete-log attacks."
                        ),
                        recommendation="Enforce DH Group 14 (2048-bit MODP) minimum, or preferably ECP-256 (Group 19) / Curve25519 (Group 31).",
                        evidence_refs=dh_refs,
                        rule_version=rule_ver,
                    )
                )

    pfs_obs = ctx.obs("ipsec.pfs_enabled")
    if not pfs_obs or pfs_obs.status in ("unknown", "not_applicable"):
        findings.append(
            FindingOut(
                finding_id="KEX-PFS-UNKNOWN",
                rule_id="KEX-004",
                severity="info",
                status="insufficient_evidence",
                title="Perfect Forward Secrecy (PFS) for Child SAs could not be verified",
                description=(
                    "No CREATE_CHILD_SA KE payload or lab configuration was present to confirm whether "
                    "Child SA rekeying uses an independent Diffie-Hellman exchange."
                ),
                recommendation="Verify PFS is enabled in peer configuration (e.g., strongSwan esp proposal includes a DH group).",
                evidence_refs=ctx.evidence_for("ipsec.pfs_enabled"),
                rule_version=rule_ver,
            )
        )
    elif pfs_obs.value is False:
        findings.append(
            FindingOut(
                finding_id="KEX-PFS-DISABLED",
                rule_id="KEX-004",
                severity="medium",
                status="confirmed",
                title="Perfect Forward Secrecy (PFS) is disabled in configuration",
                description="Without PFS on Child SAs, compromise of the IKE SA keys risks exposing subsequent session keys.",
                recommendation="Enable PFS by specifying a strong DH/ECDH group in Child SA proposals.",
                evidence_refs=ctx.evidence_for("ipsec.pfs_enabled"),
                rule_version=rule_ver,
            )
        )

    return findings
