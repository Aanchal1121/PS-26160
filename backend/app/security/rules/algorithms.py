"""Security rules evaluating known encryption and integrity algorithms."""

from __future__ import annotations

from app.schemas.finding import FindingOut
from app.security.rules import RuleContext


def evaluate_algorithm_rules(ctx: RuleContext) -> list[FindingOut]:
    """Evaluate observed or configured encryption and integrity algorithms."""
    findings: list[FindingOut] = []
    rule_ver = ctx.policy.rule_version

    encr_vals = [str(v).upper() for v in ctx.as_list("ike.encryption_algorithm")]
    encr_refs = ctx.evidence_for("ike.encryption_algorithm")

    if not encr_vals:
        findings.append(
            FindingOut(
                finding_id="ALG-ENCR-UNKNOWN",
                rule_id="ALG-001",
                severity="info",
                status="insufficient_evidence",
                title="Negotiated encryption algorithm could not be verified",
                description=(
                    "No unencrypted IKE SA proposals or lab configuration were available to confirm "
                    "the negotiated encryption algorithm. Encrypted ESP traffic does not expose algorithm names."
                ),
                recommendation=(
                    "Provide a capture containing the initial IKE_SA_INIT / Phase 1 handshake or supply "
                    "authorized lab configuration metadata."
                ),
                evidence_refs=encr_refs,
                rule_version=rule_ver,
            )
        )
    else:
        for val in encr_vals:
            # Check exact/boundary weak tokens cleanly so 3DES is not confused with DES
            if any(tok in val for tok in ctx.policy.null_encryption_tokens):
                findings.append(
                    FindingOut(
                        finding_id="ALG-ENCR-NULL",
                        rule_id="ALG-001",
                        severity="critical",
                        status="confirmed",
                        title=f"NULL encryption proposed/negotiated ({val})",
                        description="NULL encryption provides zero confidentiality for protected traffic.",
                        recommendation="Disable NULL encryption and enforce AEAD ciphers such as AES-GCM or ChaCha20-Poly1305.",
                        evidence_refs=encr_refs,
                        rule_version=rule_ver,
                    )
                )
            elif any(tok in val for tok in ctx.policy.weak_encryption_tokens):
                findings.append(
                    FindingOut(
                        finding_id="ALG-ENCR-DEPRECATED",
                        rule_id="ALG-001",
                        severity="high",
                        status="confirmed",
                        title=f"Deprecated or legacy block cipher observed ({val})",
                        description=(
                            f"Cipher '{val}' is deprecated or has known structural weaknesses (e.g., 64-bit block size)."
                        ),
                        recommendation="Migrate to AES-GCM (128/256-bit) or ChaCha20-Poly1305.",
                        evidence_refs=encr_refs,
                        rule_version=rule_ver,
                    )
                )
            elif any(tok in val for tok in ctx.policy.critical_weak_encryption_tokens) and "3DES" not in val:
                findings.append(
                    FindingOut(
                        finding_id="ALG-ENCR-DES",
                        rule_id="ALG-001",
                        severity="critical",
                        status="confirmed",
                        title=f"Broken DES cipher observed ({val})",
                        description="Single DES uses a 56-bit key and can be brute-forced trivially.",
                        recommendation="Remove DES immediately and configure AES-GCM-256 or AES-CBC-256.",
                        evidence_refs=encr_refs,
                        rule_version=rule_ver,
                    )
                )

    integ_vals = [str(v).upper() for v in ctx.as_list("ike.integrity_algorithm")]
    integ_refs = ctx.evidence_for("ike.integrity_algorithm")
    uses_aead = any("GCM" in v or "CCM" in v or "CHACHA20" in v for v in encr_vals)

    if not integ_vals and not uses_aead:
        findings.append(
            FindingOut(
                finding_id="ALG-INTEG-UNKNOWN",
                rule_id="ALG-002",
                severity="info",
                status="insufficient_evidence",
                title="Integrity / authentication algorithm could not be verified",
                description="No observable integrity transform or lab configuration was available.",
                recommendation="Include IKE handshake frames or lab configuration to verify HMAC/integrity strength.",
                evidence_refs=integ_refs,
                rule_version=rule_ver,
            )
        )
    else:
        for val in integ_vals:
            if val == "NONE" and uses_aead:
                continue
            if any(tok in val for tok in ctx.policy.weak_integrity_tokens):
                sev = "critical" if val == "NONE" else "high" if "MD5" in val else "medium"
                findings.append(
                    FindingOut(
                        finding_id=f"ALG-INTEG-WEAK-{val[:12]}",
                        rule_id="ALG-002",
                        severity=sev,
                        status="confirmed",
                        title=f"Weak or legacy integrity algorithm observed ({val})",
                        description=f"Integrity algorithm '{val}' is deprecated or provides weak collision resistance.",
                        recommendation="Use SHA-2 family integrity (HMAC-SHA2-256 or higher) or an AEAD cipher suite.",
                        evidence_refs=integ_refs,
                        rule_version=rule_ver,
                    )
                )

    return findings
