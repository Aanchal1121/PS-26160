"""Flow grouping, packet statistics, and timeline aggregation."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

import numpy as np

from app.analyzer.parser_base import NormalizedPacket, ParsedCapture


def compute_traffic_summary(parsed: ParsedCapture, analysis_id: str) -> dict[str, Any]:
    """Compute flow-level and capture-level traffic statistics."""
    packets = parsed.packets
    if not packets:
        return {
            "analysis_id": analysis_id,
            "total_packets": 0,
            "total_bytes": 0,
            "duration_seconds": 0.0,
            "first_timestamp": None,
            "last_timestamp": None,
            "ip_versions": [],
            "source_ips": [],
            "destination_ips": [],
            "protocol_counts": {},
            "packet_size_stats": {"min": 0.0, "max": 0.0, "mean": 0.0, "std": 0.0},
            "iat_stats": {"min": 0.0, "max": 0.0, "mean": 0.0, "std": 0.0},
            "flows": [],
            "timeline": [],
        }

    sorted_pkts = sorted(packets, key=lambda p: (p.timestamp_epoch, p.frame_number))
    lengths = np.array([p.packet_length for p in sorted_pkts], dtype=float)
    timestamps = np.array([p.timestamp_epoch for p in sorted_pkts], dtype=float)
    iats = np.diff(timestamps) if len(timestamps) > 1 else np.array([0.0], dtype=float)
    iats = np.clip(iats, 0.0, None)

    first_ts = sorted_pkts[0].timestamp_iso
    last_ts = sorted_pkts[-1].timestamp_iso
    duration = float(max(0.0, timestamps[-1] - timestamps[0]))

    ip_versions = sorted({f"IPv{p.ip_version}" for p in sorted_pkts if p.ip_version in (4, 6)})
    source_ips = sorted({p.src_ip for p in sorted_pkts if p.src_ip})
    destination_ips = sorted({p.dst_ip for p in sorted_pkts if p.dst_ip})
    proto_counts: dict[str, int] = defaultdict(int)
    for pkt in sorted_pkts:
        proto_counts[pkt.protocol_name] += 1

    flow_groups: dict[tuple[str | None, str | None, int | None, str, int | None, int | None], list[NormalizedPacket]] = defaultdict(list)
    for pkt in sorted_pkts:
        key = (
            pkt.src_ip,
            pkt.dst_ip,
            pkt.ip_version,
            pkt.protocol_name,
            pkt.src_port,
            pkt.dst_port,
        )
        flow_groups[key].append(pkt)

    flows: list[dict[str, Any]] = []
    for idx, (key, group) in enumerate(
        sorted(flow_groups.items(), key=lambda item: (-len(item[1]), item[0][3], item[0][0] or "")),
        start=1,
    ):
        src_ip, dst_ip, ip_ver, proto_name, src_port, dst_port = key
        grp_sizes = [p.packet_length for p in group]
        grp_ts = [p.timestamp_epoch for p in group]
        grp_iats = [max(0.0, grp_ts[i] - grp_ts[i - 1]) for i in range(1, len(grp_ts))]
        esp_spis = sorted({p.esp_details["spi"] for p in group if p.esp_details and p.esp_details.get("spi")})
        ah_spis = sorted({p.ah_details["spi"] for p in group if p.ah_details and p.ah_details.get("spi")})

        flows.append(
            {
                "flow_id": f"flow-{idx}",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "ip_version": ip_ver,
                "protocol": proto_name,
                "src_port": src_port,
                "dst_port": dst_port,
                "packet_count": len(group),
                "byte_count": int(sum(grp_sizes)),
                "first_timestamp": group[0].timestamp_iso,
                "last_timestamp": group[-1].timestamp_iso,
                "duration_seconds": round(max(0.0, grp_ts[-1] - grp_ts[0]), 6),
                "mean_packet_size": round(float(np.mean(grp_sizes)), 2),
                "min_packet_size": int(min(grp_sizes)),
                "max_packet_size": int(max(grp_sizes)),
                "mean_iat_seconds": round(float(np.mean(grp_iats)), 6) if grp_iats else None,
                "esp_spi_values": esp_spis,
                "ah_spi_values": ah_spis,
            }
        )

    timeline = _build_timeline(sorted_pkts, timestamps[0], duration)

    return {
        "analysis_id": analysis_id,
        "total_packets": len(sorted_pkts),
        "total_bytes": int(np.sum(lengths)),
        "duration_seconds": round(duration, 6),
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "ip_versions": ip_versions,
        "source_ips": source_ips,
        "destination_ips": destination_ips,
        "protocol_counts": dict(sorted(proto_counts.items())),
        "packet_size_stats": {
            "min": round(float(np.min(lengths)), 2),
            "max": round(float(np.max(lengths)), 2),
            "mean": round(float(np.mean(lengths)), 2),
            "std": round(float(np.std(lengths)), 2),
        },
        "iat_stats": {
            "min": round(float(np.min(iats)), 6),
            "max": round(float(np.max(iats)), 6),
            "mean": round(float(np.mean(iats)), 6),
            "std": round(float(np.std(iats)), 6),
        },
        "flows": flows,
        "timeline": timeline,
    }


def _build_timeline(
    packets: list[NormalizedPacket],
    start_epoch: float,
    duration: float,
    num_buckets: int = 16,
) -> list[dict[str, Any]]:
    if not packets:
        return []
    if duration <= 0.0:
        counts = _count_packet_classes(packets)
        return [
            {
                "bucket_index": 0,
                "offset_seconds": 0.0,
                "timestamp": packets[0].timestamp_iso,
                "total_packets": len(packets),
                "total_bytes": sum(p.packet_length for p in packets),
                **counts,
            }
        ]

    bucket_width = duration / num_buckets
    buckets: list[list[NormalizedPacket]] = [[] for _ in range(num_buckets)]
    for pkt in packets:
        idx = int((pkt.timestamp_epoch - start_epoch) / bucket_width)
        idx = max(0, min(num_buckets - 1, idx))
        buckets[idx].append(pkt)

    result: list[dict[str, Any]] = []
    for idx, group in enumerate(buckets):
        bucket_epoch = start_epoch + idx * bucket_width
        bucket_iso = datetime.fromtimestamp(bucket_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        counts = _count_packet_classes(group)
        result.append(
            {
                "bucket_index": idx,
                "offset_seconds": round(idx * bucket_width, 3),
                "timestamp": bucket_iso,
                "total_packets": len(group),
                "total_bytes": sum(p.packet_length for p in group),
                **counts,
            }
        )
    return result


def _count_packet_classes(packets: list[NormalizedPacket]) -> dict[str, int]:
    ike = sum(1 for p in packets if p.is_ike)
    esp = sum(1 for p in packets if p.is_esp)
    ah = sum(1 for p in packets if p.is_ah)
    other = len(packets) - ike - esp - ah
    return {
        "ike_packets": ike,
        "esp_packets": esp,
        "ah_packets": ah,
        "other_packets": other,
    }
