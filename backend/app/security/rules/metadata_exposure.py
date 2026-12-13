"""Security rules evaluating observable metadata exposure from headers and traffic patterns."""

from __future__ import annotations

from app.schemas.finding import FindingOut
from app.schemas.protocol import EvidenceRef
from app.security.rules import RuleContext


def evaluate_metadata_exposure_rules(ctx: RuleContext) -> list[FindingOut]:
    """Assess metadata visible in outer headers, IKE payloads, and packet-size patterns."""
    findings: list[FindingOut] = []
    rule_ver = ctx.policy.rule_version

    # 1. Vendor IDs exposed in unencrypted IKE
    vendor_pkts = [p for p in ctx.parsed.packets if (p.ike_details or {}).get("vendor_ids_count", 0) > 0]
    if vendor_pkts:
        refs = [
            EvidenceRef(
                frame_number=p.frame_number,
                timestamp=p.timestamp_iso,
                description=f"IKE message exposes {(p.ike_details or {}).get('vendor_ids_count')} Vendor ID payload(s).",
            )
            for p in vendor_pkts[:5]
        ]
        findings.append(
            FindingOut(
                finding_id="META-VENDOR-ID",
                rule_id="META-001",
                severity="low",
                status="confirmed",
                title="IKE Vendor ID payload(s) expose implementation fingerprinting metadata",
                description=(
                    "Unencrypted IKE negotiation packets include Vendor ID payloads that can help passive "
                    "observers fingerprint the VPN gateway software or version."
                ),
                recommendation="Suppress non-essential Vendor ID advertisements if gateway fingerprinting is a concern.",
                evidence_refs=refs,
                rule_version=rule_ver,
            )
        )

    # 2. Traffic-pattern / packet-size metadata exposure for ESP flows
    esp_count = sum(1 for p in ctx.parsed.packets if p.is_esp)
    size_stats = ctx.traffic_summary.get("packet_size_stats") or {}
    size_std = float(size_stats.get("std", 0.0))
    if esp_count >= ctx.policy.min_packets_for_pattern_check and size_std > ctx.policy.high_packet_size_uniformity_std:
        esp_first = next((p for p in ctx.parsed.packets if p.is_esp), None)
        refs = (
            [
                EvidenceRef(
                    frame_number=esp_first.frame_number,
                    timestamp=esp_first.timestamp_iso,
                    description=f"Observed {esp_count} ESP packets with size std-dev {size_std:.2f} bytes.",
                )
            ]
            if esp_first
            else []
        )
        findings.append(
            FindingOut(
                finding_id="META-SIZE-TIMING",
                rule_id="META-002",
                severity="info",
                status="confirmed",
                title="Encrypted ESP packet sizes and timing remain observable to passive observers",
                description=(
                    f"Even with ESP encryption, {esp_count} encrypted packets exhibit measurable size variation "
                    f"(std-dev {size_std:.2f} B) and inter-arrival timing patterns usable for coarse traffic analysis."
                ),
                recommendation="Where traffic-flow confidentiality is required, evaluate Traffic Flow Confidentiality (TFC) padding (RFC 4303).",
                evidence_refs=refs,
                rule_version=rule_ver,
            )
        )

    return findings
