"""Check whether tshark and optional Scapy are available in the current environment."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.analyzer.scapy_parser import ScapyCaptureParser
from app.analyzer.tshark_parser import TsharkCaptureParser


def main() -> None:
    tshark = TsharkCaptureParser()
    scapy = ScapyCaptureParser()
    print(f"tshark available: {tshark.is_available()} ({tshark.version()})")
    print(f"scapy available:  {scapy.is_available()} ({scapy.version()})")
    print("Note: The built-in pure-Python PCAP/PCAPNG parser is always available as a deterministic fallback.")


if __name__ == "__main__":
    main()
