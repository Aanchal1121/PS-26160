"""Built-in pure-Python PCAP and PCAPNG parser with IPsec/IKE dissection."""

from __future__ import annotations

import ipaddress
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.analyzer.ike_dissector import dissect_udp_4500_or_500
from app.analyzer.parser_base import CaptureParser, NormalizedPacket, ParsedCapture
from app.core.errors import AppError, ErrorCode

PCAP_MAGIC_LE_US = 0xA1B2C3D4
PCAP_MAGIC_BE_US = 0xD4C3B2A1
PCAP_MAGIC_LE_NS = 0xA1B23C4D
PCAP_MAGIC_BE_NS = 0x4D3CB2A1
PCAPNG_SHB_TYPE = 0x0A0D0D0A

LINKTYPE_NAMES: dict[int, str] = {
    0: "NULL",
    1: "ETHERNET",
    101: "RAW_IP",
    108: "LOOP",
    113: "LINUX_SLL",
    228: "IPV4",
    229: "IPV6",
    276: "LINUX_SLL2",
}

IP_PROTO_NAMES: dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
}


class BuiltinCaptureParser(CaptureParser):
    """Pure-Python PCAP and PCAPNG parser supporting Ethernet, Raw IP, Loopback, and Linux SLL."""

    PARSER_VERSION = "builtin-1.0.0"

    def is_available(self) -> bool:
        return True

    def version(self) -> str:
        return self.PARSER_VERSION

    def parse(self, file_path: Path, timeout_seconds: int = 60) -> ParsedCapture:
        del timeout_seconds  # Pure-Python parsing runs bounded in memory/file size.
        data = file_path.read_bytes()
        if len(data) < 24:
            raise AppError(ErrorCode.UNSUPPORTED_CAPTURE, "Capture file is too small or truncated.")

        magic_le = struct.unpack("<I", data[:4])[0]
        if magic_le in (PCAP_MAGIC_LE_US, PCAP_MAGIC_BE_US, PCAP_MAGIC_LE_NS, PCAP_MAGIC_BE_NS):
            return self._parse_pcap(data)
        if magic_le == PCAPNG_SHB_TYPE:
            return self._parse_pcapng(data)

        raise AppError(
            ErrorCode.UNSUPPORTED_CAPTURE,
            "File header does not match a supported PCAP or PCAPNG capture format.",
        )

    def _parse_pcap(self, data: bytes) -> ParsedCapture:
        magic_raw = struct.unpack("<I", data[:4])[0]
        if magic_raw == PCAP_MAGIC_LE_US:
            endian, ts_scale = "<", 1_000_000.0
        elif magic_raw == PCAP_MAGIC_LE_NS:
            endian, ts_scale = "<", 1_000_000_000.0
        elif magic_raw == PCAP_MAGIC_BE_US:
            endian, ts_scale = ">", 1_000_000.0
        elif magic_raw == PCAP_MAGIC_BE_NS:
            endian, ts_scale = ">", 1_000_000_000.0
        else:
            raise AppError(ErrorCode.UNSUPPORTED_CAPTURE, "Unsupported PCAP byte order or magic.")

        _ver_maj, _ver_min, _tz, _sigfigs, _snaplen, network = struct.unpack(
            f"{endian}HHIIII", data[4:24]
        )
        linktype = network & 0x0FFFFFFF

        packets: list[NormalizedPacket] = []
        warnings: list[str] = []
        offset = 24
        frame_number = 0

        while offset + 16 <= len(data):
            ts_sec, ts_subsec, incl_len, orig_len = struct.unpack(
                f"{endian}IIII", data[offset : offset + 16]
            )
            offset += 16
            if incl_len > len(data) - offset:
                warnings.append(f"Frame {frame_number + 1} truncated at end of capture.")
                break
            frame_bytes = data[offset : offset + incl_len]
            offset += incl_len
            frame_number += 1
            ts_epoch = ts_sec + (ts_subsec / ts_scale)
            packets.append(
                self._decode_frame(
                    frame_number=frame_number,
                    ts_epoch=ts_epoch,
                    frame_bytes=frame_bytes,
                    orig_len=orig_len,
                    linktype=linktype,
                )
            )

        if not packets:
            raise AppError(ErrorCode.EMPTY_CAPTURE, "Capture contains zero readable packets.")

        link_name = LINKTYPE_NAMES.get(linktype, f"LINKTYPE_{linktype}")
        return ParsedCapture(
            packets=packets,
            parser_name="builtin",
            parser_version=self.PARSER_VERSION,
            link_types=[link_name],
            warnings=warnings,
        )

    def _parse_pcapng(self, data: bytes) -> ParsedCapture:
        offset = 0
        endian = "<"
        interfaces: list[dict[str, Any]] = []
        packets: list[NormalizedPacket] = []
        warnings: list[str] = []
        frame_number = 0

        while offset + 12 <= len(data):
            block_type = struct.unpack("<I", data[offset : offset + 4])[0]
            if block_type == PCAPNG_SHB_TYPE:
                if offset + 28 > len(data):
                    break
                byte_order_magic = struct.unpack("<I", data[offset + 8 : offset + 12])[0]
                if byte_order_magic == 0x1A2B3C4D:
                    endian = "<"
                elif byte_order_magic == 0x4D3C2B1A:
                    endian = ">"
                else:
                    raise AppError(ErrorCode.UNSUPPORTED_CAPTURE, "Invalid PCAPNG byte-order magic.")
                block_len = struct.unpack(f"{endian}I", data[offset + 4 : offset + 8])[0]
                if block_len < 28 or offset + block_len > len(data):
                    raise AppError(ErrorCode.UNSUPPORTED_CAPTURE, "Malformed PCAPNG Section Header Block.")
                interfaces = []
                offset += block_len
                continue

            block_type = struct.unpack(f"{endian}I", data[offset : offset + 4])[0]
            block_len = struct.unpack(f"{endian}I", data[offset + 4 : offset + 8])[0]
            if block_len < 12 or offset + block_len > len(data):
                warnings.append("Truncated PCAPNG block encountered.")
                break

            body = data[offset + 8 : offset + block_len - 4]
            offset += block_len

            if block_type == 0x00000001 and len(body) >= 8:  # IDB
                linktype = struct.unpack(f"{endian}H", body[0:2])[0]
                ts_resol = self._extract_pcapng_ts_resol(body[8:], endian)
                interfaces.append({"linktype": linktype, "ts_resol": ts_resol})
            elif block_type == 0x00000006 and len(body) >= 20:  # EPB
                iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                    f"{endian}IIIII", body[:20]
                )
                iface = interfaces[iface_id] if iface_id < len(interfaces) else {"linktype": 1, "ts_resol": 1e-6}
                ts_raw = (ts_high << 32) | ts_low
                ts_epoch = ts_raw * iface["ts_resol"]
                frame_bytes = body[20 : 20 + cap_len]
                frame_number += 1
                packets.append(
                    self._decode_frame(
                        frame_number=frame_number,
                        ts_epoch=ts_epoch,
                        frame_bytes=frame_bytes,
                        orig_len=orig_len,
                        linktype=iface["linktype"],
                    )
                )
            elif block_type == 0x00000003 and len(body) >= 4:  # SPB
                orig_len = struct.unpack(f"{endian}I", body[:4])[0]
                iface = interfaces[0] if interfaces else {"linktype": 1}
                frame_number += 1
                packets.append(
                    self._decode_frame(
                        frame_number=frame_number,
                        ts_epoch=0.0,
                        frame_bytes=body[4:],
                        orig_len=orig_len,
                        linktype=iface["linktype"],
                    )
                )

        if not packets:
            raise AppError(ErrorCode.EMPTY_CAPTURE, "PCAPNG capture contains zero readable packets.")

        link_names = sorted(
            {LINKTYPE_NAMES.get(item["linktype"], f"LINKTYPE_{item['linktype']}") for item in interfaces}
        ) or ["UNKNOWN"]

        return ParsedCapture(
            packets=packets,
            parser_name="builtin",
            parser_version=self.PARSER_VERSION,
            link_types=link_names,
            warnings=warnings,
        )

    @staticmethod
    def _extract_pcapng_ts_resol(options: bytes, endian: str) -> float:
        offset = 0
        while offset + 4 <= len(options):
            opt_code, opt_len = struct.unpack(f"{endian}HH", options[offset : offset + 4])
            offset += 4
            if opt_code == 0:
                break
            if opt_code == 9 and opt_len >= 1 and offset < len(options):
                val = options[offset]
                if val & 0x80:
                    return 2.0 ** (-(val & 0x7F))
                return 10.0 ** (-val)
            padded = (opt_len + 3) & ~3
            offset += padded
        return 1e-6

    def _decode_frame(
        self,
        frame_number: int,
        ts_epoch: float,
        frame_bytes: bytes,
        orig_len: int,
        linktype: int,
    ) -> NormalizedPacket:
        ts_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        pkt = NormalizedPacket(
            frame_number=frame_number,
            timestamp_epoch=ts_epoch,
            timestamp_iso=ts_iso,
            packet_length=orig_len or len(frame_bytes),
        )

        ip_payload, forced_ip_ver, link_note = self._strip_link_layer(frame_bytes, linktype)
        if link_note:
            pkt.parse_notes.append(link_note)
        if ip_payload is None:
            return pkt

        if len(ip_payload) < 1:
            return pkt
        version = forced_ip_ver or ((ip_payload[0] >> 4) & 0x0F)
        if version == 4:
            self._decode_ipv4(pkt, ip_payload)
        elif version == 6:
            self._decode_ipv6(pkt, ip_payload)
        else:
            pkt.parse_notes.append(f"Unsupported network version {version}")
        return pkt

    @staticmethod
    def _strip_link_layer(frame: bytes, linktype: int) -> tuple[bytes | None, int | None, str | None]:
        if linktype == 1:  # Ethernet
            if len(frame) < 14:
                return None, None, "Truncated Ethernet frame"
            ethertype = struct.unpack(">H", frame[12:14])[0]
            offset = 14
            while ethertype in (0x8100, 0x88A8) and offset + 4 <= len(frame):
                ethertype = struct.unpack(">H", frame[offset + 2 : offset + 4])[0]
                offset += 4
            if ethertype == 0x0800:
                return frame[offset:], 4, None
            if ethertype == 0x86DD:
                return frame[offset:], 6, None
            if ethertype == 0x0806:
                return None, None, "ARP frame"
            return None, None, f"Non-IP EtherType 0x{ethertype:04x}"
        if linktype in (101, 228):
            return frame, 4 if linktype == 228 else None, None
        if linktype == 229:
            return frame, 6, None
        if linktype in (0, 108):  # Null/Loopback
            if len(frame) < 4:
                return None, None, "Truncated loopback header"
            return frame[4:], None, None
        if linktype == 113:  # Linux SLL
            if len(frame) < 16:
                return None, None, "Truncated Linux SLL header"
            proto = struct.unpack(">H", frame[14:16])[0]
            if proto in (0x0800, 0x86DD):
                return frame[16:], 4 if proto == 0x0800 else 6, None
            return None, None, f"Non-IP SLL protocol 0x{proto:04x}"
        if linktype == 276:  # Linux SLL2
            if len(frame) < 20:
                return None, None, "Truncated Linux SLL2 header"
            proto = struct.unpack(">H", frame[0:2])[0]
            if proto in (0x0800, 0x86DD):
                return frame[20:], 4 if proto == 0x0800 else 6, None
            return None, None, f"Non-IP SLL2 protocol 0x{proto:04x}"
        return None, None, f"Unsupported linktype {linktype}"

    def _decode_ipv4(self, pkt: NormalizedPacket, data: bytes) -> None:
        if len(data) < 20:
            pkt.parse_notes.append("Truncated IPv4 header")
            return
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            pkt.parse_notes.append("Invalid IPv4 header length")
            return
        total_len = struct.unpack(">H", data[2:4])[0]
        frag_field = struct.unpack(">H", data[6:8])[0]
        frag_offset = (frag_field & 0x1FFF) * 8
        ip_proto = data[9]
        pkt.ip_version = 4
        pkt.ip_protocol = ip_proto
        pkt.src_ip = str(ipaddress.IPv4Address(data[12:16]))
        pkt.dst_ip = str(ipaddress.IPv4Address(data[16:20]))
        pkt.protocol_name = IP_PROTO_NAMES.get(ip_proto, f"IP_{ip_proto}")

        if frag_offset > 0:
            pkt.parse_notes.append("Non-initial IPv4 fragment")
            return
        end = min(len(data), total_len) if total_len >= ihl else len(data)
        self._decode_transport(pkt, ip_proto, data[ihl:end])

    def _decode_ipv6(self, pkt: NormalizedPacket, data: bytes) -> None:
        if len(data) < 40:
            pkt.parse_notes.append("Truncated IPv6 header")
            return
        payload_len = struct.unpack(">H", data[4:6])[0]
        next_hdr = data[6]
        pkt.ip_version = 6
        pkt.src_ip = str(ipaddress.IPv6Address(data[8:24]))
        pkt.dst_ip = str(ipaddress.IPv6Address(data[24:40]))

        end = min(len(data), 40 + payload_len)
        offset = 40
        ext_headers = {0, 43, 44, 60}
        hops = 0
        while next_hdr in ext_headers and offset + 2 <= end and hops < 8:
            hops += 1
            if next_hdr == 44:  # Fragment header
                if offset + 8 > end:
                    break
                frag_off = struct.unpack(">H", data[offset + 2 : offset + 4])[0] & 0xFFF8
                next_hdr = data[offset]
                offset += 8
                if frag_off > 0:
                    pkt.ip_protocol = next_hdr
                    pkt.protocol_name = IP_PROTO_NAMES.get(next_hdr, f"IP_{next_hdr}")
                    pkt.parse_notes.append("Non-initial IPv6 fragment")
                    return
            else:
                if offset + 8 > end:
                    break
                hdr_len = (data[offset + 1] + 1) * 8
                next_hdr = data[offset]
                offset += hdr_len

        pkt.ip_protocol = next_hdr
        pkt.protocol_name = IP_PROTO_NAMES.get(next_hdr, f"IP_{next_hdr}")
        self._decode_transport(pkt, next_hdr, data[offset:end])

    def _decode_transport(self, pkt: NormalizedPacket, ip_proto: int, payload: bytes) -> None:
        if ip_proto == 50:  # ESP
            pkt.is_esp = True
            pkt.protocol_name = "ESP"
            if len(payload) >= 8:
                spi, seq = struct.unpack(">II", payload[:8])
                pkt.esp_details = {
                    "spi": f"0x{spi:08x}",
                    "sequence_number": seq,
                    "udp_encapsulated": False,
                }
            else:
                pkt.parse_notes.append("Truncated ESP header")
            return

        if ip_proto == 51:  # AH
            pkt.is_ah = True
            pkt.protocol_name = "AH"
            if len(payload) >= 12:
                next_hdr = payload[0]
                ah_len = (payload[1] + 2) * 4
                spi, seq = struct.unpack(">II", payload[4:12])
                pkt.ah_details = {
                    "spi": f"0x{spi:08x}",
                    "sequence_number": seq,
                    "next_header": next_hdr,
                    "header_length": ah_len,
                }
            else:
                pkt.parse_notes.append("Truncated AH header")
            return

        if ip_proto == 17 and len(payload) >= 8:  # UDP
            src_port, dst_port, udp_len = struct.unpack(">HHH", payload[:6])
            pkt.src_port = src_port
            pkt.dst_port = dst_port
            udp_end = min(len(payload), udp_len) if udp_len >= 8 else len(payload)
            udp_body = payload[8:udp_end]

            if src_port in (500, 4500) or dst_port in (500, 4500):
                dissected = dissect_udp_4500_or_500(udp_body, src_port, dst_port)
                kind = dissected["kind"]
                pkt.parse_notes.extend(dissected.get("notes", []))
                if kind == "ike":
                    pkt.is_ike = True
                    pkt.protocol_name = "IKE"
                    pkt.ike_details = dissected["ike"]
                elif kind == "esp":
                    pkt.is_esp = True
                    pkt.protocol_name = "ESP-NAT-T"
                    pkt.esp_details = dissected["esp"]
                elif kind == "natt_keepalive":
                    pkt.is_natt_keepalive = True
                    pkt.protocol_name = "NAT-T-Keepalive"
            elif src_port == 53 or dst_port == 53:
                pkt.protocol_name = "DNS"
            return

        if ip_proto == 6 and len(payload) >= 4:  # TCP
            src_port, dst_port = struct.unpack(">HH", payload[:4])
            pkt.src_port = src_port
            pkt.dst_port = dst_port
            if 80 in (src_port, dst_port):
                pkt.protocol_name = "HTTP"
            elif 443 in (src_port, dst_port):
                pkt.protocol_name = "HTTPS"
            elif 22 in (src_port, dst_port):
                pkt.protocol_name = "SSH"
            else:
                pkt.protocol_name = "TCP"
