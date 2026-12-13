"""Unit tests for transparent scoring, penalty caps, and provisional status."""

from __future__ import annotations

from pathlib import Path

from app.analyzer.builtin_parser import BuiltinCaptureParser
from app.analyzer.evidence import extract_protocol_observations
from app.analyzer.flow_features import compute_traffic_summary
from app.security.engine import run_security_rules
from app.security.scoring import compute_security_score


def test_unknown_findings_never_penalize_and_mark_provisional(samples_dir: Path) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "esp_only_capture.pcapng")
    summary = compute_traffic_summary(parsed, "test-esp")
    obs = extract_protocol_observations(parsed)
    findings = run_security_rules(parsed, obs, summary)
    score = compute_security_score(findings, obs)

    assert score.score == 100
    assert score.penalties == []
    assert score.score_status == "provisional"
    assert score.evidence_coverage == 0.0
    assert "Provisional" in score.coverage_note


def test_weak_capture_receives_penalties_and_critical_risk(samples_dir: Path) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "ikev1_weak_des_dh2.pcap")
    summary = compute_traffic_summary(parsed, "test-weak")
    obs = extract_protocol_observations(parsed)
    findings = run_security_rules(parsed, obs, summary)
    score = compute_security_score(findings, obs)

    assert score.score < 40
    assert score.risk_level == "critical"
    assert len(score.penalties) >= 4


def test_complete_evidence_coverage_marks_score_complete(samples_dir: Path) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "ikev2_aes_gcm_strong.pcap")
    summary = compute_traffic_summary(parsed, "test-strong")
    obs = extract_protocol_observations(
        parsed,
        lab_config={"pfs_enabled": True, "replay_protection": True},
    )
    findings = run_security_rules(parsed, obs, summary)
    score = compute_security_score(findings, obs)

    assert score.evidence_coverage >= 0.70
    assert score.score_status == "complete"
    assert score.risk_level == "low"
    assert score.score == 100
