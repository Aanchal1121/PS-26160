"""Parser selection and capture normalization entry point."""

from __future__ import annotations

from pathlib import Path

from app.analyzer.builtin_parser import BuiltinCaptureParser
from app.analyzer.parser_base import CaptureParser, ParsedCapture
from app.analyzer.scapy_parser import ScapyCaptureParser
from app.analyzer.tshark_parser import TsharkCaptureParser
from app.core.config import Settings
from app.core.errors import AppError, ErrorCode


def select_parser(settings: Settings) -> CaptureParser:
    """Choose the configured parser backend with safe fallback when set to 'auto'."""
    backend = settings.parser_backend.strip().lower()
    if backend == "builtin":
        return BuiltinCaptureParser()
    if backend == "tshark":
        parser = TsharkCaptureParser(settings.tshark_path)
        if not parser.is_available():
            raise AppError(ErrorCode.PARSER_UNAVAILABLE, "Configured parser 'tshark' is unavailable.")
        return parser
    if backend == "scapy":
        parser = ScapyCaptureParser()
        if not parser.is_available():
            raise AppError(ErrorCode.PARSER_UNAVAILABLE, "Configured parser 'scapy' is unavailable.")
        return parser

    # Auto mode: prefer builtin pure-Python dissector for deterministic IKE/ESP/AH
    # extraction without external binary dependencies; tshark/scapy remain selectable.
    return BuiltinCaptureParser()


def parse_capture(file_path: Path, settings: Settings) -> ParsedCapture:
    """Parse and normalize a capture file using the selected parser."""
    parser = select_parser(settings)
    return parser.parse(file_path, timeout_seconds=settings.analysis_timeout_seconds)
