"""Security rules evaluating replay-protection evidence without overclaiming."""

from __future__ import annotations

from collections import defaultdict

from app.schemas.finding import FindingOut
from app.schemas.protocol import EvidenceRef
from app.security.rules import RuleContext


def evaluate_replay_protection_rules(ctx: RuleContext) -> list[FindingOut]:
    """Assess replay protection using explicit config or observable sequence anomalies."""
    findings: list[FindingOut] = []
    rule_ver = ctx.policy.rule_version

    obs = ctx.obs("ipsec.replay_protection")
    if obs and obs.status == "configured" and obs.value is False:
        findings.append(
            FindingOut(
                finding_id="REPLAY-DISABLED",
                rule_id="REP-001",
                severity="high",
                status="confirmed",
                title="IPsec anti-replay protection is disabled in configuration",
                description="Disabling the anti-replay window allows attackers to replay captured ESP/AH packets.",
                recommendation="Enable IPsec anti-replay protection on all VPN endpoints.",
                evidence_refs=ctx.evidence_for("ipsec.replay_protection"),
                rule_version=rule_ver,
            )
        )
        return findings

    # Inspect observable ESP/AH sequence numbers for duplicates or stuck zero sequences
    seen_seqs: dict[tuple[str, str], list[int]] = defaultdict(list)
    duplicate_refs: list[EvidenceRef] = []
    zero_seq_refs: list[EvidenceRef] = []

    for pkt in ctx.parsed.packets:
        details = pkt.esp_details or pkt.ah_details
        if not details:
            continue
        spi = details.get("spi")
        seq = details.get("sequence_number")
        if spi is None or seq is None:
            continue
        proto_tag = "ESP" if pkt.is_esp else "AH"
        key = (proto_tag, str(spi))
        if seq == 0 and len(zero_seq_refs) < 5:
            zero_seq_refs.append(
                EvidenceRef(
                    frame_number=pkt.frame_number,
                    timestamp=pkt.timestamp_iso,
                    description=f"{proto_tag} SPI {spi} observed with sequence number 0.",
                )
            )
        if seq in seen_seqs[key] and len(duplicate_refs) < 5:
            duplicate_refs.append(
                EvidenceRef(
                    frame_number=pkt.frame_number,
                    timestamp=pkt.timestamp_iso,
                    description=f"Duplicate {proto_tag} sequence {seq} on SPI {spi}.",
                )
            )
        seen_seqs[key].append(seq)

    if duplicate_refs:
        findings.append(
            FindingOut(
                finding_id="REPLAY-DUP-SEQ",
                rule_id="REP-002",
                severity="medium",
                status="potential",
                title="Duplicate ESP/AH sequence numbers observed in capture",
                description=(
                    "Identical SPI and sequence numbers appeared more than once. This may indicate packet "
                    "retransmission, capture duplication at multiple interfaces, or an active replay attempt."
                ),
                recommendation="Correlate with endpoint anti-replay drop counters and capture vantage point.",
                evidence_refs=duplicate_refs,
                rule_version=rule_ver,
            )
        )
    elif zero_seq_refs and len(seen_seqs) > 0:
        findings.append(
            FindingOut(
                finding_id="REPLAY-ZERO-SEQ",
                rule_id="REP-002",
                severity="medium",
                status="potential",
                title="ESP/AH packets observed with sequence number 0",
                description="Sequence numbers set to 0 can indicate replay protection is disabled or uninitialized.",
                recommendation="Verify replay-window enforcement on both tunnel endpoints.",
                evidence_refs=zero_seq_refs,
                rule_version=rule_ver,
            )
        )

    if not obs or obs.status == "unknown":
        findings.append(
            FindingOut(
                finding_id="REPLAY-UNKNOWN",
                rule_id="REP-001",
                severity="info",
                status="insufficient_evidence",
                title="Endpoint anti-replay configuration cannot be confirmed from passive capture",
                description=(
                    "Observing incrementing ESP/AH sequence numbers shows packets carry sequence fields, "
                    "but does not prove the receiving peer enforces an anti-replay window."
                ),
                recommendation="Confirm anti-replay window settings directly on VPN gateway configurations.",
                evidence_refs=ctx.evidence_for("ipsec.replay_protection"),
                rule_version=rule_ver,
            )
        )

    return findings
