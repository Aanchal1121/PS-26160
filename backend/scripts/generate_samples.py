"""Generate sanitized synthetic PCAP/PCAPNG sample captures in data/samples/."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path


def build_ethernet_frame(src_ip: str, dst_ip: str, ip_proto: int, l4_payload: bytes) -> bytes:
    """Wrap an IPv4 + L4 payload in an Ethernet II header."""
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    total_len = 20 + len(l4_payload)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        ip_proto,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    return eth + ip_hdr + l4_payload


def build_udp(src_port: int, dst_port: int, body: bytes) -> bytes:
    return struct.pack(">HHHH", src_port, dst_port, 8 + len(body), 0) + body


def build_tcp(src_port: int, dst_port: int, body: bytes = b"") -> bytes:
    return struct.pack(">HHIIHHHH", src_port, dst_port, 1, 0, 0x5018, 65535, 0, 0) + body


def build_esp(spi: int, seq: int, payload_len: int = 64) -> bytes:
    return struct.pack(">II", spi, seq) + (b"\xaa" * payload_len)


def build_ikev2_sa_init(
    encr_id: int = 20,  # AES_GCM_16
    key_bits: int | None = 256,
    prf_id: int = 5,  # PRF_HMAC_SHA2_256
    dh_id: int = 14,  # MODP_2048
    integ_id: int | None = None,
) -> bytes:
    """Construct a valid IKEv2 IKE_SA_INIT packet with SA + KE + NAT-D Notify."""
    transforms: list[bytes] = []

    def make_transform(last_sub: int, t_type: int, t_id: int, attrs: bytes = b"") -> bytes:
        t_len = 8 + len(attrs)
        return struct.pack(">BBHBBH", last_sub, 0, t_len, t_type, 0, t_id) + attrs

    encr_attrs = struct.pack(">HH", 0x800E, key_bits) if key_bits else b""
    transforms.append(make_transform(3, 1, encr_id, encr_attrs))
    transforms.append(make_transform(3, 2, prf_id))
    if integ_id is not None:
        transforms.append(make_transform(3, 3, integ_id))
    transforms.append(make_transform(0, 4, dh_id))

    transforms_bytes = b"".join(transforms)
    prop_len = 8 + len(transforms_bytes)
    proposal = struct.pack(">BBHBBBB", 0, 0, prop_len, 1, 1, 0, len(transforms)) + transforms_bytes
    sa_payload = struct.pack(">BBH", 34, 0, 4 + len(proposal)) + proposal  # next=34 (KE)

    ke_body = struct.pack(">HH", dh_id, 0) + (b"\x11" * 32)
    ke_payload = struct.pack(">BBH", 41, 0, 4 + len(ke_body)) + ke_body  # next=41 (Notify)

    notify_body = struct.pack(">BBH", 1, 0, 16388) + (b"\x22" * 8)  # NAT_DETECTION_SOURCE_IP
    notify_payload = struct.pack(">BBH", 0, 0, 4 + len(notify_body)) + notify_body

    body = sa_payload + ke_payload + notify_payload
    total_len = 28 + len(body)
    hdr = struct.pack(
        ">8s8sBBBBII",
        b"\x01\x02\x03\x04\x05\x06\x07\x08",
        b"\x00" * 8,
        33,  # SA
        0x20,  # IKEv2
        34,  # IKE_SA_INIT
        0x08,  # Initiator
        0,
        total_len,
    )
    return hdr + body


def build_ikev1_aggressive_weak() -> bytes:
    """Construct an IKEv1 Aggressive Mode packet with DES, MD5, DH Group 2, long lifetime, and Vendor ID."""
    attrs = b"".join(
        [
            struct.pack(">HH", 0x8001, 1),  # DES_CBC
            struct.pack(">HH", 0x8002, 1),  # MD5
            struct.pack(">HH", 0x8003, 1),  # PSK
            struct.pack(">HH", 0x8004, 2),  # MODP_1024 (Group 2)
            struct.pack(">HH", 0x800B, 1),  # Life Type: Seconds
            struct.pack(">HHI", 0x000C, 4, 172800),  # 48 hours
        ]
    )
    transform = struct.pack(">BBHBBH", 0, 0, 8 + len(attrs), 1, 1, 0) + attrs
    proposal = struct.pack(">BBHBBBB", 0, 0, 8 + len(transform), 1, 1, 0, 1) + transform
    sa_body = struct.pack(">II", 1, 1) + proposal
    sa_payload = struct.pack(">BBH", 13, 0, 4 + len(sa_body)) + sa_body  # next=13 (Vendor ID)

    vid_body = b"strongSwan-Lab-Demo"
    vid_payload = struct.pack(">BBH", 0, 0, 4 + len(vid_body)) + vid_body

    body = sa_payload + vid_payload
    total_len = 28 + len(body)
    hdr = struct.pack(
        ">8s8sBBBBII",
        b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11",
        b"\x00" * 8,
        1,  # IKEv1 SA
        0x10,  # IKEv1
        4,  # Aggressive Mode
        0,
        0,
        total_len,
    )
    return hdr + body


def write_pcap(path: Path, frames: list[tuple[float, bytes]]) -> None:
    """Write a standard little-endian microsecond PCAP file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for ts, frame in frames:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def write_pcapng(path: Path, frames: list[tuple[float, bytes]]) -> None:
    """Write a standard little-endian PCAPNG file with SHB, IDB, and EPB blocks."""
    path.parent.mkdir(parents=True, exist_ok=True)
    blocks: list[bytes] = []

    # SHB (type 0x0a0d0d0a, len 28)
    shb = struct.pack("<IIIHHQI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, 0xFFFFFFFFFFFFFFFF, 28)
    blocks.append(shb)

    # IDB (type 0x00000001, linktype=1 Ethernet, snaplen=65535, len 20)
    idb = struct.pack("<IIHHII", 0x00000001, 20, 1, 0, 65535, 20)
    blocks.append(idb)

    for ts, frame in frames:
        ts_us = int(ts * 1_000_000)
        ts_high = (ts_us >> 32) & 0xFFFFFFFF
        ts_low = ts_us & 0xFFFFFFFF
        pad_len = (-len(frame)) % 4
        padded = frame + (b"\x00" * pad_len)
        block_len = 32 + len(padded)
        epb = (
            struct.pack("<IIIIIII", 0x00000006, block_len, 0, ts_high, ts_low, len(frame), len(frame))
            + padded
            + struct.pack("<I", block_len)
        )
        blocks.append(epb)

    path.write_bytes(b"".join(blocks))


def main() -> None:
    samples_dir = Path(__file__).resolve().parents[2] / "data" / "samples"
    base_ts = 1760000000.0

    # 1. Strong IKEv2 + ESP sample
    strong_frames: list[tuple[float, bytes]] = [
        (base_ts + 0.0, build_ethernet_frame("192.0.2.10", "198.51.100.20", 17, build_udp(500, 500, build_ikev2_sa_init()))),
        (base_ts + 0.05, build_ethernet_frame("198.51.100.20", "192.0.2.10", 17, build_udp(500, 500, build_ikev2_sa_init()))),
    ]
    for i in range(1, 21):
        src, dst = ("192.0.2.10", "198.51.100.20") if i % 2 else ("198.51.100.20", "192.0.2.10")
        spi = 0x11223344 if i % 2 else 0x55667788
        strong_frames.append((base_ts + 0.1 + i * 0.05, build_ethernet_frame(src, dst, 50, build_esp(spi, i, 128 + (i % 4) * 64))))
    write_pcap(samples_dir / "ikev2_aes_gcm_strong.pcap", strong_frames)

    # 2. Weak IKEv1 Aggressive + DES + DH2 + Cleartext HTTP sample
    weak_frames: list[tuple[float, bytes]] = [
        (base_ts + 0.0, build_ethernet_frame("192.0.2.11", "198.51.100.21", 17, build_udp(500, 500, build_ikev1_aggressive_weak()))),
    ]
    for i in range(1, 11):
        weak_frames.append((base_ts + 0.2 + i * 0.1, build_ethernet_frame("192.0.2.11", "198.51.100.21", 50, build_esp(0xCAFEBABE, i, 96))))
    for j in range(3):
        weak_frames.append((base_ts + 1.5 + j * 0.1, build_ethernet_frame("192.0.2.11", "203.0.113.50", 6, build_tcp(49152 + j, 80, b"GET / HTTP/1.1\r\n\r\n"))))
    write_pcap(samples_dir / "ikev1_weak_des_dh2.pcap", weak_frames)

    # 3. ESP-only NAT-T PCAPNG sample (unknown negotiation parameters)
    esp_only_frames: list[tuple[float, bytes]] = []
    for i in range(1, 21):
        esp_payload = build_esp(0xAABBCCDD, i, 200)
        esp_only_frames.append((base_ts + i * 0.03, build_ethernet_frame("10.10.0.2", "10.20.0.2", 17, build_udp(4500, 4500, esp_payload))))
    write_pcapng(samples_dir / "esp_only_capture.pcapng", esp_only_frames)

    print(f"Generated sample captures in {samples_dir}")


if __name__ == "__main__":
    main()
