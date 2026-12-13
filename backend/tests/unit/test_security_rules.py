"""Unit tests for deterministic security rules across all rule families."""

from __future__ import annotations

from pathlib import Path

from app.analyzer.builtin_parser import BuiltinCaptureParser
from app.analyzer.evidence import extract_protocol_observations
from app.analyzer.flow_features import compute_traffic_summary
from app.security.engine import run_security_rules


def test_weak_ikev1_capture_triggers_expected_confirmed_findings(samples_dir: Path) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "ikev1_weak_des_dh2.pcap")
    summary = compute_traffic_summary(parsed, "test-weak")
    obs = extract_protocol_observations(parsed)
    findings = run_security_rules(parsed, obs, summary)
    by_id = {f.finding_id: f for f in findings}

    assert by_id["ALG-ENCR-DES"].severity == "critical"
    assert by_id["ALG-ENCR-DES"].status == "confirmed"
    assert by_id["ALG-ENCR-DES"].assessment_status == "Observed"
    assert by_id["ALG-ENCR-DES"].confidence_score >= 0.9
    assert by_id["KEX-IKEV1-AGGRESSIVE"].severity == "high"
    assert by_id["KEX-IKEV1-AGGRESSIVE"].status == "confirmed"
    assert by_id["KEX-DH-WEAK"].severity == "high"
    assert by_id["LIFE-EXCESSIVE"].severity == "medium"
    assert by_id["VIS-NON-IPSEC-TRAFFIC"].status == "potential"
    assert by_id["VIS-NON-IPSEC-TRAFFIC"].assessment_status == "Inferred"
    assert 0.5 <= by_id["VIS-NON-IPSEC-TRAFFIC"].confidence_score < 0.9
    assert by_id["META-VENDOR-ID"].status == "confirmed"
    assert len(by_id["ALG-ENCR-DES"].evidence_refs) > 0


def test_esp_only_capture_does_not_fabricate_algorithm_vulnerabilities(samples_dir: Path) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "esp_only_capture.pcapng")
    summary = compute_traffic_summary(parsed, "test-esp")
    obs = extract_protocol_observations(parsed)
    findings = run_security_rules(parsed, obs, summary)
    by_id = {f.finding_id: f for f in findings}

    assert by_id["ALG-ENCR-UNKNOWN"].status == "insufficient_evidence"
    assert by_id["ALG-ENCR-UNKNOWN"].assessment_status == "Not Evaluated"
    assert by_id["ALG-ENCR-UNKNOWN"].confidence_score == 0.0
    assert by_id["KEX-DH-UNKNOWN"].status == "insufficient_evidence"
    assert by_id["REPLAY-UNKNOWN"].status == "insufficient_evidence"
    assert "ALG-ENCR-DES" not in by_id
    assert "ALG-ENCR-NULL" not in by_id
