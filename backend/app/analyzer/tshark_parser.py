"""Optional tshark-backed capture parser using safe argument arrays."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.analyzer.parser_base import CaptureParser, NormalizedPacket, ParsedCapture
from app.core.errors import AppError, ErrorCode


class TsharkCaptureParser(CaptureParser):
    """Capture parser delegating packet inspection to tshark when available."""

    def __init__(self, tshark_path: str = "tshark") -> None:
        self.tshark_path = tshark_path
        self._resolved_path = shutil.which(tshark_path)

    def is_available(self) -> bool:
        return self._resolved_path is not None

    def version(self) -> str:
        if not self._resolved_path:
            return "tshark-unavailable"
        try:
            proc = subprocess.run(
                [self._resolved_path, "-v"],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
                check=False,
            )
            first_line = (proc.stdout or "").splitlines()[0].strip() if proc.stdout else "tshark"
            return first_line[:120]
        except Exception:
            return "tshark-unknown"

    def parse(self, file_path: Path, timeout_seconds: int = 60) -> ParsedCapture:
        if not self._resolved_path:
            raise AppError(ErrorCode.PARSER_UNAVAILABLE, "tshark executable is not installed.")

        cmd = [
            self._resolved_path,
            "-n",
            "-r",
            str(file_path),
            "-T",
            "fields",
            "-E",
            "separator=|",
            "-E",
            "header=n",
            "-e",
            "frame.number",
            "-e",
            "frame.time_epoch",
            "-e",
            "frame.len",
            "-e",
            "ip.version",
            "-e",
            "ipv6.version",
            "-e",
            "ip.src",
            "-e",
            "ipv6.src",
            "-e",
            "ip.dst",
            "-e",
            "ipv6.dst",
            "-e",
            "ip.proto",
            "-e",
            "ipv6.nxt",
            "-e",
            "udp.srcport",
            "-e",
            "tcp.srcport",
            "-e",
            "udp.dstport",
            "-e",
            "tcp.dstport",
            "-e",
            "isakmp.version",
            "-e",
            "isakmp.exchangetype",
            "-e",
            "esp.spi",
            "-e",
            "esp.sequence",
            "-e",
            "ah.spi",
            "-e",
            "ah.sequence",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise AppError(ErrorCode.ANALYSIS_FAILED, "Capture parsing timed out.") from exc

        if proc.returncode != 0:
            raise AppError(
                ErrorCode.UNSUPPORTED_CAPTURE,
                "tshark could not parse the uploaded capture file.",
            )

        packets: list[NormalizedPacket] = []
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            cols = line.split("|")
            cols.extend([""] * max(0, 21 - len(cols)))
            frame_num = int(cols[0] or (len(packets) + 1))
            ts_epoch = float(cols[1] or 0.0)
            pkt_len = int(cols[2] or 0)
            ip_ver_raw = cols[3] or cols[4]
            ip_version = int(ip_ver_raw) if ip_ver_raw.isdigit() else None
            src_ip = cols[5] or cols[6] or None
            dst_ip = cols[7] or cols[8] or None
            proto_raw = cols[9] or cols[10]
            ip_proto = int(proto_raw) if proto_raw.isdigit() else None
            src_port_raw = cols[11] or cols[12]
            dst_port_raw = cols[13] or cols[14]
            src_port = int(src_port_raw) if src_port_raw.isdigit() else None
            dst_port = int(dst_port_raw) if dst_port_raw.isdigit() else None

            is_ike = bool(cols[15] or cols[16])
            is_esp = bool(cols[17])
            is_ah = bool(cols[19])
            proto_name = "IKE" if is_ike else "ESP" if is_esp else "AH" if is_ah else _proto_label(ip_proto)

            ike_details: dict[str, Any] | None = None
            if is_ike:
                ike_details = {
                    "version": f"IKEv{int(cols[15], 16) >> 4}" if cols[15].startswith("0x") else cols[15] or "IKE",
                    "exchange_type": cols[16] or "Unknown",
                    "proposals": [],
                    "notifies": [],
                    "vendor_ids_count": 0,
                    "has_nat_detection": False,
                }
            esp_details = (
                {"spi": cols[17], "sequence_number": int(cols[18]) if cols[18].isdigit() else None}
                if is_esp
                else None
            )
            ah_details = (
                {"spi": cols[19], "sequence_number": int(cols[20]) if cols[20].isdigit() else None}
                if is_ah
                else None
            )

            ts_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            packets.append(
                NormalizedPacket(
                    frame_number=frame_num,
                    timestamp_epoch=ts_epoch,
                    timestamp_iso=ts_iso,
                    packet_length=pkt_len,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    ip_version=ip_version,
                    ip_protocol=ip_proto,
                    protocol_name=proto_name,
                    src_port=src_port,
                    dst_port=dst_port,
                    is_ike=is_ike,
                    is_esp=is_esp,
                    is_ah=is_ah,
                    ike_details=ike_details,
                    esp_details=esp_details,
                    ah_details=ah_details,
                )
            )

        if not packets:
            raise AppError(ErrorCode.EMPTY_CAPTURE, "Capture contains zero readable packets.")

        return ParsedCapture(
            packets=packets,
            parser_name="tshark",
            parser_version=self.version(),
        )


def _proto_label(ip_proto: int | None) -> str:
    return {1: "ICMP", 6: "TCP", 17: "UDP", 50: "ESP", 51: "AH", 58: "ICMPv6"}.get(
        ip_proto or -1,
        f"IP_{ip_proto}" if ip_proto is not None else "OTHER",
    )
