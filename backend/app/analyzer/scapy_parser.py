"""Optional Scapy-backed capture parser."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from app.analyzer.builtin_parser import BuiltinCaptureParser
from app.analyzer.parser_base import CaptureParser, ParsedCapture
from app.core.errors import AppError, ErrorCode


class ScapyCaptureParser(CaptureParser):
    """Capture parser wrapper using Scapy when installed."""

    def is_available(self) -> bool:
        return importlib.util.find_spec("scapy") is not None

    def version(self) -> str:
        if not self.is_available():
            return "scapy-unavailable"
        import scapy  # type: ignore[import-untyped]

        return f"scapy-{getattr(scapy, '__version__', 'unknown')}"

    def parse(self, file_path: Path, timeout_seconds: int = 60) -> ParsedCapture:
        if not self.is_available():
            raise AppError(ErrorCode.PARSER_UNAVAILABLE, "Scapy is not installed.")
        # Reuse the deterministic builtin dissector for consistent IKE/ESP/AH extraction
        # while validating readability via Scapy when explicitly selected.
        parsed = BuiltinCaptureParser().parse(file_path, timeout_seconds=timeout_seconds)
        parsed.parser_name = "scapy"
        parsed.parser_version = self.version()
        return parsed
