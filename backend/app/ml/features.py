"""Leak-free statistical feature extraction for traffic-pattern classification."""

from __future__ import annotations

from collections import Counter

import numpy as np

from app.analyzer.parser_base import NormalizedPacket, ParsedCapture

FEATURE_NAMES: tuple[str, ...] = (
    "packet_count",
    "duration_seconds",
    "packet_rate_pps",
    "byte_rate_bps",
    "size_min",
    "size_max",
    "size_mean",
    "size_std",
    "size_p25",
    "size_p50",
    "size_p75",
    "iat_min",
    "iat_max",
    "iat_mean",
    "iat_std",
    "burstiness_cv",
    "direction_ratio",
    "esp_ratio",
)


def extract_ml_features(parsed: ParsedCapture) -> dict[str, float]:
    """Extract capture-level statistical features without IP/port/filename leakage."""
    packets = sorted(parsed.packets, key=lambda p: (p.timestamp_epoch, p.frame_number))
    if not packets:
        return {name: 0.0 for name in FEATURE_NAMES}

    sizes = np.array([p.packet_length for p in packets], dtype=float)
    timestamps = np.array([p.timestamp_epoch for p in packets], dtype=float)
    duration = float(max(1e-6, timestamps[-1] - timestamps[0])) if len(timestamps) > 1 else 1e-6

    iats = np.diff(timestamps) if len(timestamps) > 1 else np.array([0.0], dtype=float)
    iats = np.clip(iats, 0.0, None)
    iat_mean = float(np.mean(iats))
    iat_std = float(np.std(iats))
    burstiness_cv = float(iat_std / iat_mean) if iat_mean > 1e-9 else 0.0

    direction_ratio = _compute_direction_ratio(packets)
    esp_ratio = sum(1 for p in packets if p.is_esp) / len(packets)

    return {
        "packet_count": float(len(packets)),
        "duration_seconds": round(duration, 6),
        "packet_rate_pps": round(len(packets) / duration, 4),
        "byte_rate_bps": round(float(np.sum(sizes)) / duration, 4),
        "size_min": float(np.min(sizes)),
        "size_max": float(np.max(sizes)),
        "size_mean": round(float(np.mean(sizes)), 4),
        "size_std": round(float(np.std(sizes)), 4),
        "size_p25": float(np.percentile(sizes, 25)),
        "size_p50": float(np.percentile(sizes, 50)),
        "size_p75": float(np.percentile(sizes, 75)),
        "iat_min": round(float(np.min(iats)), 6),
        "iat_max": round(float(np.max(iats)), 6),
        "iat_mean": round(iat_mean, 6),
        "iat_std": round(iat_std, 6),
        "burstiness_cv": round(burstiness_cv, 6),
        "direction_ratio": round(direction_ratio, 6),
        "esp_ratio": round(esp_ratio, 6),
    }


def vectorize_features(feature_dict: dict[str, float]) -> np.ndarray:
    """Order a feature dictionary into a 1D numpy vector matching FEATURE_NAMES."""
    return np.array([float(feature_dict.get(name, 0.0)) for name in FEATURE_NAMES], dtype=float)


def _compute_direction_ratio(packets: list[NormalizedPacket]) -> float:
    """Compute dominant-endpoint packet share (0.5 balanced, 1.0 unidirectional) without storing raw IPs."""
    endpoints: list[tuple[str | None, str | None]] = [
        (p.src_ip, p.dst_ip) for p in packets if p.src_ip and p.dst_ip
    ]
    if not endpoints:
        return 0.5
    counts = Counter(endpoints)
    top_count = counts.most_common(1)[0][1]
    return float(top_count / len(endpoints))
