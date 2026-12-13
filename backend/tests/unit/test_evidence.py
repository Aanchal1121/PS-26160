"""Unit tests for evidence provenance and unknown-vs-observed separation."""

from __future__ import annotations

from pathlib import Path

from app.analyzer.builtin_parser import BuiltinCaptureParser
from app.analyzer.evidence import extract_protocol_observations


def test_esp_only_capture_marks_unknown_without_guessing_mode(samples_dir: Path) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "esp_only_capture.pcapng")
    observations = {o.field: o for o in extract_protocol_observations(parsed)}

    assert observations["ipsec.esp_present"].value is True
    assert observations["ipsec.esp_present"].status == "observed"
    assert observations["ipsec.nat_traversal"].value == "detected"
    assert observations["ipsec.nat_traversal"].status == "observed"

    # Must not fabricate negotiated algorithms or Tunnel/Transport mode
    assert observations["ike.encryption_algorithm"].status == "unknown"
    assert observations["ike.dh_group"].status == "unknown"
    assert observations["ipsec.mode"].value == "unknown"
    assert observations["ipsec.mode"].status == "unknown"
    assert observations["ipsec.replay_protection"].status == "unknown"


def test_lab_config_populates_configured_status(samples_dir: Path) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "esp_only_capture.pcapng")
    observations = {
        o.field: o
        for o in extract_protocol_observations(
            parsed,
            lab_config={
                "mode": "tunnel",
                "pfs_enabled": True,
                "replay_protection": True,
                "encryption_algorithm": "AES_GCM_16-256",
            },
        )
    }

    assert observations["ipsec.mode"].value == "tunnel"
    assert observations["ipsec.mode"].status == "configured"
    assert observations["ipsec.mode"].source == "lab_config"
    assert observations["ipsec.pfs_enabled"].value is True
    assert observations["ipsec.replay_protection"].value is True
    assert observations["ike.encryption_algorithm"].value == "AES_GCM_16-256"
    assert observations["ike.encryption_algorithm"].status == "configured"
