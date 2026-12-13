"""Unit tests for PCAP/PCAPNG parsing and packet normalization."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

import pytest

from app.analyzer.builtin_parser import BuiltinCaptureParser
from app.core.errors import AppError, ErrorCode
from scripts.generate_samples import (
    build_esp,
    build_ethernet_frame,
    build_ikev2_sa_init,
    build_udp,
    write_pcap,
    write_pcapng,
)


def test_parse_ikev2_pcap_extracts_proposals_and_esp(samples_dir: Path) -> None:
    parser = BuiltinCaptureParser()
    parsed = parser.parse(samples_dir / "ikev2_aes_gcm_strong.pcap")

    assert len(parsed.packets) == 22
    ike_pkts = [p for p in parsed.packets if p.is_ike]
    esp_pkts = [p for p in parsed.packets if p.is_esp]
    assert len(ike_pkts) == 2
    assert len(esp_pkts) == 20

    details = ike_pkts[0].ike_details
    assert details is not None
    assert details["version"] == "IKEv2"
    assert details["exchange_type"] == "IKE_SA_INIT"
    assert details["has_nat_detection"] is True
    transforms = details["proposals"][0]["transforms"]
    assert "AES_GCM_16-256" in transforms["encryption"]
    assert "PRF_HMAC_SHA2_256" in transforms["prf"]
    assert "MODP_2048 (Group 14)" in transforms["dh_group"]


def test_parse_natt_keepalive_and_ike_over_4500(tmp_path: Path) -> None:
    base_ts = 1760000000.0
    ike_natt = b"\x00\x00\x00\x00" + build_ikev2_sa_init()
    frames = [
        (base_ts, build_ethernet_frame("10.0.0.1", "10.0.0.2", 17, build_udp(4500, 4500, b"\xff"))),
        (base_ts + 0.1, build_ethernet_frame("10.0.0.1", "10.0.0.2", 17, build_udp(4500, 4500, ike_natt))),
        (base_ts + 0.2, build_ethernet_frame("10.0.0.1", "10.0.0.2", 17, build_udp(4500, 4500, build_esp(0x12345678, 1)))),
    ]
    cap = tmp_path / "natt.pcap"
    write_pcap(cap, frames)

    parsed = BuiltinCaptureParser().parse(cap)
    assert parsed.packets[0].is_natt_keepalive is True
    assert parsed.packets[1].is_ike is True
    assert parsed.packets[1].ike_details["nat_t_encapsulated"] is True
    assert parsed.packets[2].is_esp is True
    assert parsed.packets[2].esp_details["udp_encapsulated"] is True
    assert parsed.packets[2].esp_details["spi"] == "0x12345678"


def test_parse_ipv6_ah_pcapng(tmp_path: Path) -> None:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x86\xdd"
    ah_payload = struct.pack(">BBHII", 59, 1, 0, 0x00ABCDEF, 7) + b"\x00" * 4
    ipv6_hdr = struct.pack(
        ">IHBB16s16s",
        0x60000000,
        len(ah_payload),
        51,  # AH
        64,
        ipaddress.IPv6Address("2001:db8::1").packed,
        ipaddress.IPv6Address("2001:db8::2").packed,
    )
    cap = tmp_path / "ipv6_ah.pcapng"
    write_pcapng(cap, [(1760000000.0, eth + ipv6_hdr + ah_payload)])

    parsed = BuiltinCaptureParser().parse(cap)
    pkt = parsed.packets[0]
    assert pkt.ip_version == 6
    assert pkt.is_ah is True
    assert pkt.ah_details["spi"] == "0x00abcdef"
    assert pkt.ah_details["sequence_number"] == 7


def test_malformed_capture_raises_unsupported_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"NOT_A_VALID_PCAP_FILE_HEADER_123456")
    with pytest.raises(AppError) as exc_info:
        BuiltinCaptureParser().parse(bad)
    assert exc_info.value.error_code == ErrorCode.UNSUPPORTED_CAPTURE
