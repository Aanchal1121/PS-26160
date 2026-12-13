"""Optional ML prediction wrapper that fails gracefully when no model is configured."""

from __future__ import annotations

from typing import Any

import joblib

from app.analyzer.parser_base import ParsedCapture
from app.core.config import Settings
from app.ml.features import FEATURE_NAMES, extract_ml_features, vectorize_features
from app.schemas.analysis import MLResultOut

ML_LIMITATIONS_TEXT = (
    "Traffic-pattern estimate derived solely from outer packet sizes and inter-arrival timing. "
    "It does not decrypt ESP payloads or identify specific inner applications with certainty, "
    "and does not affect the deterministic security score."
)


def predict_traffic_pattern(parsed: ParsedCapture, settings: Settings) -> tuple[MLResultOut, dict[str, Any] | None]:
    """Run optional ML inference if enabled and a valid model artifact exists."""
    if not settings.ml_enabled:
        return MLResultOut(available=False, reason="ML classification is disabled in configuration."), None

    model_path = settings.ml_model_path
    if not model_path.exists():
        return MLResultOut(available=False, reason="Model not configured"), None

    try:
        artifact = joblib.load(model_path)
        pipeline = artifact["pipeline"]
        feature_names = tuple(artifact.get("feature_names", FEATURE_NAMES))
        classes = [str(c) for c in artifact.get("classes", [])]
        model_name = str(artifact.get("model_name", "TrafficPatternClassifier"))
        model_version = str(artifact.get("model_version", "unknown"))
    except Exception:
        return MLResultOut(available=False, reason="Configured ML model could not be loaded."), None

    if feature_names != FEATURE_NAMES:
        return MLResultOut(available=False, reason="Model feature schema mismatch."), None

    if len(parsed.packets) < 5:
        return (
            MLResultOut(
                available=True,
                predicted_class="insufficient_packets",
                confidence=0.0,
                probabilities={},
                model_name=model_name,
                model_version=model_version,
                supported_classes=classes,
                low_confidence_warning=True,
                reason="Capture has fewer than 5 packets; statistical traffic-pattern estimation is unreliable.",
                limitations=ML_LIMITATIONS_TEXT,
            ),
            artifact.get("metrics"),
        )

    feat_dict = extract_ml_features(parsed)
    vec = vectorize_features(feat_dict).reshape(1, -1)

    probs_arr = pipeline.predict_proba(vec)[0]
    probabilities = {str(cls): round(float(prob), 4) for cls, prob in zip(pipeline.classes_, probs_arr)}
    best_cls = max(probabilities, key=lambda k: probabilities[k])
    confidence = probabilities[best_cls]
    low_conf = confidence < settings.ml_confidence_threshold

    return (
        MLResultOut(
            available=True,
            predicted_class=best_cls,
            confidence=confidence,
            probabilities=probabilities,
            model_name=model_name,
            model_version=model_version,
            supported_classes=classes,
            low_confidence_warning=low_conf,
            reason=(
                "Low prediction confidence; traffic pattern may be mixed or out-of-distribution."
                if low_conf
                else None
            ),
            limitations=ML_LIMITATIONS_TEXT,
        ),
        artifact.get("metrics"),
    )
