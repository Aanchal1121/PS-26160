"""Unit tests for optional ML traffic-pattern classifier and leakage prevention."""

from __future__ import annotations

from pathlib import Path

from app.analyzer.builtin_parser import BuiltinCaptureParser
from app.core.config import Settings
from app.ml.features import FEATURE_NAMES, extract_ml_features
from app.ml.predict import predict_traffic_pattern
from app.ml.train import generate_synthetic_lab_dataset, train_traffic_classifier


def test_missing_model_returns_unavailable_without_fabrication(
    samples_dir: Path,
    test_settings: Settings,
) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "ikev2_aes_gcm_strong.pcap")
    ml_res, metrics = predict_traffic_pattern(parsed, test_settings)

    assert ml_res.available is False
    assert ml_res.predicted_class is None
    assert metrics is None


def test_ml_feature_schema_and_session_split_training(
    samples_dir: Path,
    tmp_path: Path,
    test_settings: Settings,
) -> None:
    parsed = BuiltinCaptureParser().parse(samples_dir / "ikev2_aes_gcm_strong.pcap")
    feats = extract_ml_features(parsed)
    assert tuple(feats.keys()) == FEATURE_NAMES

    model_path = tmp_path / "model.joblib"
    samples = generate_synthetic_lab_dataset(seed=7, sessions_per_class=15)
    artifact = train_traffic_classifier(samples, model_path)
    assert artifact["metrics"]["accuracy"] >= 0.85

    trained_settings = Settings(
        storage_dir=test_settings.storage_dir,
        upload_dir=test_settings.upload_dir,
        report_dir=test_settings.report_dir,
        ml_enabled=True,
        ml_model_path=model_path,
        ml_confidence_threshold=0.99,  # Force low-confidence warning check
    )
    ml_res, metrics = predict_traffic_pattern(parsed, trained_settings)
    assert ml_res.available is True
    assert ml_res.predicted_class in artifact["classes"]
    assert ml_res.low_confidence_warning is True
    assert metrics is not None
    assert "does not decrypt ESP payloads" in (ml_res.limitations or "")
