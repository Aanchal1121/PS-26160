"""Traffic and flow statistics schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class FlowRecordOut(BaseModel):
    """Observable endpoint/protocol flow statistics."""

    flow_id: str
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_version: int | None = None
    protocol: str
    src_port: int | None = None
    dst_port: int | None = None
    packet_count: int
    byte_count: int
    first_timestamp: str | None = None
    last_timestamp: str | None = None
    duration_seconds: float
    mean_packet_size: float
    min_packet_size: int
    max_packet_size: int
    mean_iat_seconds: float | None = None
    esp_spi_values: list[str] = Field(default_factory=list)
    ah_spi_values: list[str] = Field(default_factory=list)


class TimelineBucketOut(BaseModel):
    """Time-bucketed packet and byte counts for dashboard charts."""

    bucket_index: int
    offset_seconds: float
    timestamp: str | None = None
    total_packets: int
    total_bytes: int
    ike_packets: int
    esp_packets: int
    ah_packets: int
    other_packets: int


class TrafficSummaryOut(BaseModel):
    """Response for GET /analyses/{analysis_id}/traffic."""

    analysis_id: str
    total_packets: int
    total_bytes: int
    duration_seconds: float
    first_timestamp: str | None = None
    last_timestamp: str | None = None
    ip_versions: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    destination_ips: list[str] = Field(default_factory=list)
    protocol_counts: dict[str, int] = Field(default_factory=dict)
    packet_size_stats: dict[str, float] = Field(default_factory=dict)
    iat_stats: dict[str, float] = Field(default_factory=dict)
    flows: list[FlowRecordOut] = Field(default_factory=list)
    timeline: list[TimelineBucketOut] = Field(default_factory=list)
