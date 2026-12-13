"""Evidence extraction separating observed, configured, inferred, and unknown facts."""

from __future__ import annotations

from typing import Any

from app.analyzer.parser_base import NormalizedPacket, ParsedCapture
from app.schemas.protocol import EvidenceRef, ObservationStatus, ProtocolObservationOut


def _ref(pkt: NormalizedPacket, description: str) -> EvidenceRef:
    return EvidenceRef(
        frame_number=pkt.frame_number,
        timestamp=pkt.timestamp_iso,
        description=description,
    )


def extract_protocol_observations(
    parsed: ParsedCapture,
    lab_config: dict[str, Any] | None = None,
) -> list[ProtocolObservationOut]:
    """Extract normalized protocol observations with explicit provenance."""
    lab = lab_config or {}
    packets = parsed.packets
    ike_pkts = [p for p in packets if p.is_ike]
    esp_pkts = [p for p in packets if p.is_esp]
    ah_pkts = [p for p in packets if p.is_ah]
    natt_pkts = [p for p in packets if p.is_natt_keepalive or (p.esp_details or {}).get("udp_encapsulated") or (p.ike_details or {}).get("nat_t_encapsulated")]
    non_ipsec_pkts = [p for p in packets if not (p.is_ike or p.is_esp or p.is_ah or p.is_natt_keepalive)]

    observations: list[ProtocolObservationOut] = []

    # 1. Network IP versions
    ip_versions = sorted({f"IPv{p.ip_version}" for p in packets if p.ip_version in (4, 6)})
    observations.append(
        ProtocolObservationOut(
            field="network.ip_versions",
            value=ip_versions or "unknown",
            status="observed" if ip_versions else "unknown",
            source="pcap",
            evidence=[_ref(packets[0], f"First network packet observed ({ip_versions})")] if ip_versions else [],
        )
    )

    # 2. IKE version & exchanges
    if ike_pkts:
        versions = sorted({p.ike_details["version"] for p in ike_pkts if p.ike_details and p.ike_details.get("version")})
        exchanges = sorted({p.ike_details["exchange_type"] for p in ike_pkts if p.ike_details and p.ike_details.get("exchange_type")})
        observations.append(
            ProtocolObservationOut(
                field="ike.version",
                value=versions[0] if len(versions) == 1 else versions,
                status="observed",
                source="ike_parse",
                evidence=[_ref(p, f"IKE header parsed ({(p.ike_details or {}).get('version')})") for p in ike_pkts[:5]],
            )
        )
        observations.append(
            ProtocolObservationOut(
                field="ike.exchange_types",
                value=exchanges,
                status="observed",
                source="ike_parse",
                evidence=[_ref(p, f"Exchange {(p.ike_details or {}).get('exchange_type')}") for p in ike_pkts[:5]],
            )
        )
    else:
        observations.append(
            ProtocolObservationOut(
                field="ike.version",
                value="unknown",
                status="unknown",
                source="pcap",
                evidence=[],
            )
        )
        observations.append(
            ProtocolObservationOut(
                field="ike.exchange_types",
                value="unknown",
                status="unknown",
                source="pcap",
                evidence=[],
            )
        )

    # 3. Negotiated / configured algorithms & DH / lifetime
    encr_vals, encr_refs = _collect_transform_values(ike_pkts, "encryption")
    integ_vals, integ_refs = _collect_transform_values(ike_pkts, "integrity")
    prf_vals, prf_refs = _collect_transform_values(ike_pkts, "prf")
    dh_vals, dh_refs = _collect_dh_values(ike_pkts)
    auth_vals, auth_refs = _collect_transform_values(ike_pkts, "auth_method")
    life_vals, life_refs = _collect_transform_values(ike_pkts, "lifetime_seconds")

    observations.append(
        _obs_with_lab_fallback(
            field="ike.encryption_algorithm",
            observed_vals=encr_vals,
            observed_refs=encr_refs,
            lab_value=lab.get("encryption_algorithm"),
            obs_source="ike_parse",
        )
    )
    observations.append(
        _obs_with_lab_fallback(
            field="ike.integrity_algorithm",
            observed_vals=integ_vals,
            observed_refs=integ_refs,
            lab_value=lab.get("integrity_algorithm"),
            obs_source="ike_parse",
        )
    )
    observations.append(
        _obs_with_lab_fallback(
            field="ike.prf_algorithm",
            observed_vals=prf_vals,
            observed_refs=prf_refs,
            lab_value=lab.get("prf_algorithm"),
            obs_source="ike_parse",
        )
    )
    observations.append(
        _obs_with_lab_fallback(
            field="ike.dh_group",
            observed_vals=dh_vals,
            observed_refs=dh_refs,
            lab_value=lab.get("dh_group"),
            obs_source="ike_parse",
        )
    )
    observations.append(
        _obs_with_lab_fallback(
            field="ike.auth_method",
            observed_vals=auth_vals,
            observed_refs=auth_refs,
            lab_value=lab.get("auth_method"),
            obs_source="ike_parse",
        )
    )
    observations.append(
        _obs_with_lab_fallback(
            field="ike.sa_lifetime_seconds",
            observed_vals=life_vals,
            observed_refs=life_refs,
            lab_value=lab.get("sa_lifetime_seconds"),
            obs_source="ike_parse",
        )
    )

    # 4. ESP / AH presence & SPIs
    esp_spis = sorted({p.esp_details["spi"] for p in esp_pkts if p.esp_details and p.esp_details.get("spi")})
    observations.append(
        ProtocolObservationOut(
            field="ipsec.esp_present",
            value=bool(esp_pkts),
            status="observed",
            source="pcap",
            evidence=[_ref(p, f"ESP packet observed (SPI={(p.esp_details or {}).get('spi')})") for p in esp_pkts[:5]],
        )
    )
    if esp_pkts:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.esp_spis",
                value=esp_spis,
                status="observed",
                source="pcap",
                evidence=[_ref(esp_pkts[0], f"Observed {len(esp_spis)} distinct ESP SPI(s)")],
            )
        )

    observations.append(
        ProtocolObservationOut(
            field="ipsec.ah_present",
            value=bool(ah_pkts),
            status="observed",
            source="pcap",
            evidence=[_ref(p, f"AH packet observed (SPI={(p.ah_details or {}).get('spi')})") for p in ah_pkts[:5]],
        )
    )

    # 5. NAT-T detection
    nat_notifies = [p for p in ike_pkts if (p.ike_details or {}).get("has_nat_detection")]
    if natt_pkts or nat_notifies:
        refs = [_ref(p, "UDP/4500 NAT-T traffic or NAT detection notify") for p in (natt_pkts or nat_notifies)[:5]]
        observations.append(
            ProtocolObservationOut(
                field="ipsec.nat_traversal",
                value="detected",
                status="observed",
                source="pcap",
                evidence=refs,
            )
        )
    else:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.nat_traversal",
                value="not_observed",
                status="observed" if (ike_pkts or esp_pkts) else "unknown",
                source="pcap",
                evidence=[],
            )
        )

    # 6. Mode, PFS, Replay protection — must not fabricate from encrypted ESP alone
    if lab.get("mode"):
        observations.append(
            ProtocolObservationOut(
                field="ipsec.mode",
                value=str(lab["mode"]),
                status="configured",
                source="lab_config",
                evidence=[EvidenceRef(description="Mode read from supplied lab configuration.")],
            )
        )
    else:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.mode",
                value="unknown",
                status="unknown",
                source="pcap",
                evidence=[
                    EvidenceRef(
                        description="Tunnel vs Transport mode cannot be verified with certainty from encrypted ESP packets alone."
                    )
                ],
            )
        )

    create_child_with_ke = [
        p
        for p in ike_pkts
        if (p.ike_details or {}).get("exchange_type") == "CREATE_CHILD_SA"
        and (p.ike_details or {}).get("ke_dh_group")
    ]
    if lab.get("pfs_enabled") is not None:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.pfs_enabled",
                value=bool(lab["pfs_enabled"]),
                status="configured",
                source="lab_config",
                evidence=[EvidenceRef(description="PFS setting read from supplied lab configuration.")],
            )
        )
    elif create_child_with_ke:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.pfs_enabled",
                value=True,
                status="observed",
                source="ike_parse",
                evidence=[_ref(create_child_with_ke[0], "CREATE_CHILD_SA contains KE payload indicating PFS.")],
            )
        )
    else:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.pfs_enabled",
                value="unknown",
                status="unknown",
                source="pcap",
                evidence=[],
            )
        )

    if lab.get("replay_protection") is not None:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.replay_protection",
                value=bool(lab["replay_protection"]),
                status="configured",
                source="lab_config",
                evidence=[EvidenceRef(description="Replay protection read from supplied lab configuration.")],
            )
        )
    else:
        observations.append(
            ProtocolObservationOut(
                field="ipsec.replay_protection",
                value="unknown",
                status="unknown",
                source="pcap",
                evidence=[
                    EvidenceRef(
                        description="Endpoint anti-replay window configuration cannot be verified from passive capture alone."
                    )
                ],
            )
        )

    # 7. Non-IPsec traffic presence
    non_ipsec_protos = sorted({p.protocol_name for p in non_ipsec_pkts})
    observations.append(
        ProtocolObservationOut(
            field="capture.non_ipsec_traffic_present",
            value={"present": bool(non_ipsec_pkts), "protocols": non_ipsec_protos, "packet_count": len(non_ipsec_pkts)},
            status="observed",
            source="pcap",
            evidence=[_ref(p, f"Non-IPsec packet ({p.protocol_name})") for p in non_ipsec_pkts[:5]],
        )
    )

    return observations


def _collect_transform_values(
    ike_pkts: list[NormalizedPacket],
    transform_key: str,
) -> tuple[list[Any], list[EvidenceRef]]:
    seen: list[Any] = []
    refs: list[EvidenceRef] = []
    for pkt in ike_pkts:
        details = pkt.ike_details or {}
        for prop in details.get("proposals", []):
            vals = (prop.get("transforms") or {}).get(transform_key, [])
            for v in vals:
                if v not in seen:
                    seen.append(v)
                if len(refs) < 5:
                    refs.append(_ref(pkt, f"Proposal {prop.get('proposal_number')} {transform_key}: {v}"))
    return seen, refs


def _collect_dh_values(ike_pkts: list[NormalizedPacket]) -> tuple[list[str], list[EvidenceRef]]:
    seen: list[str] = []
    refs: list[EvidenceRef] = []
    vals, refs = _collect_transform_values(ike_pkts, "dh_group")
    seen.extend(vals)
    for pkt in ike_pkts:
        ke_group = (pkt.ike_details or {}).get("ke_dh_group")
        if ke_group:
            if ke_group not in seen:
                seen.append(ke_group)
            if len(refs) < 5:
                refs.append(_ref(pkt, f"IKE KE payload group: {ke_group}"))
    return seen, refs


def _obs_with_lab_fallback(
    field: str,
    observed_vals: list[Any],
    observed_refs: list[EvidenceRef],
    lab_value: Any,
    obs_source: str,
) -> ProtocolObservationOut:
    if observed_vals:
        value = observed_vals[0] if len(observed_vals) == 1 else observed_vals
        return ProtocolObservationOut(
            field=field,
            value=value,
            status="observed",
            source=obs_source,  # type: ignore[arg-type]
            evidence=observed_refs,
        )
    if lab_value is not None:
        return ProtocolObservationOut(
            field=field,
            value=lab_value,
            status="configured",
            source="lab_config",
            evidence=[EvidenceRef(description=f"{field} provided by lab configuration.")],
        )
    return ProtocolObservationOut(
        field=field,
        value="unknown",
        status="unknown",
        source="pcap",
        evidence=[],
    )
