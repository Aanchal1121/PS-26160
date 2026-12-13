"""Parser interface and normalized packet structures."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class NormalizedPacket:
    """Parser-independent representation of a single captured frame."""

    frame_number: int
    timestamp_epoch: float
    timestamp_iso: str
    packet_length: int
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_version: int | None = None
    ip_protocol: int | None = None
    protocol_name: str = "OTHER"
    src_port: int | None = None
    dst_port: int | None = None
    is_ike: bool = False
    is_esp: bool = False
    is_ah: bool = False
    is_natt_keepalive: bool = False
    ike_details: dict[str, Any] | None = None
    esp_details: dict[str, Any] | None = None
    ah_details: dict[str, Any] | None = None
    parse_notes: list[str] = field(default_factory=list)


@dataclass
class ParsedCapture:
    """Normalized output returned by any CaptureParser implementation."""

    packets: list[NormalizedPacket]
    parser_name: str
    parser_version: str
    link_types: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class CaptureParser(ABC):
    """Abstract base class for PCAP/PCAPNG capture parsers."""

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if this parser backend can run in the current environment."""

    @abstractmethod
    def version(self) -> str:
        """Return human-readable parser identifier and version."""

    @abstractmethod
    def parse(self, file_path: Path, timeout_seconds: int = 60) -> ParsedCapture:
        """Parse the capture file and return normalized packet records."""
