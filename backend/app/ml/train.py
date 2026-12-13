"""Offline training pipeline using session-grouped train/test splitting."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.ml.evaluate import evaluate_predictions
from app.ml.features import FEATURE_NAMES, vectorize_features

SUPPORTED_CLASSES: tuple[str, ...] = (
    "interactive",
    "bulk_transfer",
    "streaming_like",
    "icmp_like",
)


@dataclass
class LabeledSessionSample:
    """One capture session's extracted features, label, and session group ID."""

    session_id: str
    label: str
    features: dict[str, float]


def generate_synthetic_lab_dataset(seed: int = 42, sessions_per_class: int = 25) -> list[LabeledSessionSample]:
    """Generate a reproducible synthetic session dataset mirroring lab traffic patterns.

    Intended strictly for baseline prototyping and pipeline verification until replaced
    with controlled strongSwan testbed captures.
    """
    rng = np.random.default_rng(seed)
    samples: list[LabeledSessionSample] = []

    for idx in range(sessions_per_class):
        # 1. interactive: small-to-medium packets, irregular bursts, moderate rate
        samples.append(
            LabeledSessionSample(
                session_id=f"interactive-{idx}",
                label="interactive",
                features={
                    "packet_count": float(rng.integers(30, 140)),
                    "duration_seconds": float(rng.uniform(4.0, 20.0)),
                    "packet_rate_pps": float(rng.uniform(3.0, 18.0)),
                    "byte_rate_bps": float(rng.uniform(400.0, 3500.0)),
                    "size_min": float(rng.integers(68, 96)),
                    "size_max": float(rng.integers(220, 620)),
                    "size_mean": float(rng.uniform(110.0, 240.0)),
                    "size_std": float(rng.uniform(35.0, 120.0)),
                    "size_p25": float(rng.uniform(80.0, 120.0)),
                    "size_p50": float(rng.uniform(100.0, 190.0)),
                    "size_p75": float(rng.uniform(150.0, 310.0)),
                    "iat_min": float(rng.uniform(0.002, 0.02)),
                    "iat_max": float(rng.uniform(0.4, 2.5)),
                    "iat_mean": float(rng.uniform(0.06, 0.35)),
                    "iat_std": float(rng.uniform(0.08, 0.55)),
                    "burstiness_cv": float(rng.uniform(1.1, 2.6)),
                    "direction_ratio": float(rng.uniform(0.50, 0.65)),
                    "esp_ratio": float(rng.uniform(0.85, 1.0)),
                },
            )
        )

        # 2. bulk_transfer: large MTU-sized packets, high byte rate, skewed direction
        samples.append(
            LabeledSessionSample(
                session_id=f"bulk-{idx}",
                label="bulk_transfer",
                features={
                    "packet_count": float(rng.integers(150, 900)),
                    "duration_seconds": float(rng.uniform(2.0, 15.0)),
                    "packet_rate_pps": float(rng.uniform(40.0, 250.0)),
                    "byte_rate_bps": float(rng.uniform(45000.0, 320000.0)),
                    "size_min": float(rng.integers(90, 220)),
                    "size_max": float(rng.integers(1320, 1480)),
                    "size_mean": float(rng.uniform(1120.0, 1420.0)),
                    "size_std": float(rng.uniform(110.0, 360.0)),
                    "size_p25": float(rng.uniform(980.0, 1360.0)),
                    "size_p50": float(rng.uniform(1280.0, 1440.0)),
                    "size_p75": float(rng.uniform(1380.0, 1460.0)),
                    "iat_min": float(rng.uniform(0.0002, 0.004)),
                    "iat_max": float(rng.uniform(0.04, 0.35)),
                    "iat_mean": float(rng.uniform(0.004, 0.025)),
                    "iat_std": float(rng.uniform(0.004, 0.035)),
                    "burstiness_cv": float(rng.uniform(0.5, 1.4)),
                    "direction_ratio": float(rng.uniform(0.75, 0.96)),
                    "esp_ratio": float(rng.uniform(0.90, 1.0)),
                },
            )
        )

        # 3. streaming_like: medium-to-large packets, steady cadence (low IAT CV)
        samples.append(
            LabeledSessionSample(
                session_id=f"streaming-{idx}",
                label="streaming_like",
                features={
                    "packet_count": float(rng.integers(100, 450)),
                    "duration_seconds": float(rng.uniform(5.0, 20.0)),
                    "packet_rate_pps": float(rng.uniform(18.0, 65.0)),
                    "byte_rate_bps": float(rng.uniform(12000.0, 68000.0)),
                    "size_min": float(rng.integers(450, 720)),
                    "size_max": float(rng.integers(950, 1280)),
                    "size_mean": float(rng.uniform(740.0, 1060.0)),
                    "size_std": float(rng.uniform(45.0, 140.0)),
                    "size_p25": float(rng.uniform(680.0, 920.0)),
                    "size_p50": float(rng.uniform(760.0, 1050.0)),
                    "size_p75": float(rng.uniform(840.0, 1140.0)),
                    "iat_min": float(rng.uniform(0.008, 0.025)),
                    "iat_max": float(rng.uniform(0.035, 0.11)),
                    "iat_mean": float(rng.uniform(0.015, 0.055)),
                    "iat_std": float(rng.uniform(0.002, 0.015)),
                    "burstiness_cv": float(rng.uniform(0.08, 0.35)),
                    "direction_ratio": float(rng.uniform(0.72, 0.92)),
                    "esp_ratio": float(rng.uniform(0.90, 1.0)),
                },
            )
        )

        # 4. icmp_like: small fixed-size periodic request/reply pairs
        samples.append(
            LabeledSessionSample(
                session_id=f"icmp-{idx}",
                label="icmp_like",
                features={
                    "packet_count": float(rng.integers(10, 60)),
                    "duration_seconds": float(rng.uniform(5.0, 30.0)),
                    "packet_rate_pps": float(rng.uniform(0.8, 3.0)),
                    "byte_rate_bps": float(rng.uniform(80.0, 380.0)),
                    "size_min": float(rng.integers(96, 136)),
                    "size_max": float(rng.integers(112, 160)),
                    "size_mean": float(rng.uniform(108.0, 144.0)),
                    "size_std": float(rng.uniform(0.0, 8.0)),
                    "size_p25": float(rng.uniform(104.0, 140.0)),
                    "size_p50": float(rng.uniform(108.0, 144.0)),
                    "size_p75": float(rng.uniform(112.0, 148.0)),
                    "iat_min": float(rng.uniform(0.001, 0.02)),
                    "iat_max": float(rng.uniform(0.9, 1.1)),
                    "iat_mean": float(rng.uniform(0.4, 1.05)),
                    "iat_std": float(rng.uniform(0.35, 0.65)),
                    "burstiness_cv": float(rng.uniform(0.5, 1.1)),
                    "direction_ratio": float(rng.uniform(0.49, 0.55)),
                    "esp_ratio": float(rng.uniform(0.80, 1.0)),
                },
            )
        )

    return samples


def train_traffic_classifier(
    samples: list[LabeledSessionSample],
    output_path: Path,
    model_version: str = "0.1.0-baseline",
    test_size: float = 0.25,
    seed: int = 42,
) -> dict[str, Any]:
    """Train and evaluate a baseline classifier using session-grouped splits."""
    X = np.vstack([vectorize_features(s.features) for s in samples])
    y = np.array([s.label for s in samples])
    groups = np.array([s.session_id for s in samples])

    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    train_idx, test_idx = next(splitter.split(X, y, groups))

    train_groups = set(groups[train_idx].tolist())
    test_groups = set(groups[test_idx].tolist())
    assert train_groups.isdisjoint(test_groups), "Session leakage detected between train and test splits!"

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            ("clf", RandomForestClassifier(n_estimators=120, random_state=seed)),
        ]
    )
    pipeline.fit(X[train_idx], y[train_idx])

    y_pred = pipeline.predict(X[test_idx]).tolist()
    labels = sorted(set(y.tolist()))
    metrics = evaluate_predictions(y[test_idx].tolist(), y_pred, labels)
    metrics["train_sessions"] = len(train_groups)
    metrics["test_sessions"] = len(test_groups)

    artifact = {
        "model_name": "RandomForestTrafficPatternClassifier",
        "model_version": model_version,
        "feature_names": list(FEATURE_NAMES),
        "classes": list(pipeline.classes_),
        "pipeline": pipeline,
        "metrics": metrics,
        "dataset_note": "Baseline traffic-pattern model trained on session-split capture statistics.",
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, output_path)
    return artifact


def main() -> None:
    parser = argparse.ArgumentParser(description="Train baseline IPsec traffic-pattern ML classifier.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[3] / "data" / "models" / "traffic_classifier.joblib",
        help="Path to write the trained joblib model artifact.",
    )
    args = parser.parse_args()
    samples = generate_synthetic_lab_dataset()
    artifact = train_traffic_classifier(samples, args.output)
    print(f"Trained {artifact['model_name']} ({artifact['model_version']}) -> {args.output}")
    print(f"Test metrics: accuracy={artifact['metrics']['accuracy']}, macro_f1={artifact['metrics']['macro_f1']}")


if __name__ == "__main__":
    main()
