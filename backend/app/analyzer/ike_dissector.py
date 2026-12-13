"""Pure-Python IKEv1 / IKEv2 and NAT-T payload dissector."""

from __future__ import annotations

import struct
from typing import Any

IKEV2_EXCHANGE_TYPES: dict[int, str] = {
    34: "IKE_SA_INIT",
    35: "IKE_AUTH",
    36: "CREATE_CHILD_SA",
    37: "INFORMATIONAL",
    38: "IKE_SESSION_RESUME",
}

IKEV1_EXCHANGE_TYPES: dict[int, str] = {
    1: "Base",
    2: "Main Mode",
    4: "Aggressive Mode",
    5: "Informational",
    32: "Quick Mode",
    33: "New Group Mode",
}

IKEV2_ENCR_ALGORITHMS: dict[int, str] = {
    1: "DES_IV64",
    2: "DES",
    3: "3DES",
    4: "RC5",
    5: "IDEA",
    6: "CAST",
    7: "BLOWFISH",
    8: "3IDEA",
    9: "DES_IV32",
    11: "NULL",
    12: "AES_CBC",
    13: "AES_CTR",
    14: "AES_CCM_8",
    15: "AES_CCM_12",
    16: "AES_CCM_16",
    18: "AES_GCM_8",
    19: "AES_GCM_12",
    20: "AES_GCM_16",
    23: "CAMELLIA_CBC",
    28: "CHACHA20_POLY1305",
}

IKEV2_PRF_ALGORITHMS: dict[int, str] = {
    1: "PRF_HMAC_MD5",
    2: "PRF_HMAC_SHA1",
    3: "PRF_HMAC_TIGER",
    4: "PRF_AES128_XCBC",
    5: "PRF_HMAC_SHA2_256",
    6: "PRF_HMAC_SHA2_384",
    7: "PRF_HMAC_SHA2_512",
    8: "PRF_AES128_CMAC",
}

IKEV2_INTEG_ALGORITHMS: dict[int, str] = {
    0: "NONE",
    1: "AUTH_HMAC_MD5_96",
    2: "AUTH_HMAC_SHA1_96",
    3: "AUTH_DES_MAC",
    4: "AUTH_KPDK_MD5",
    5: "AUTH_AES_XCBC_96",
    6: "AUTH_HMAC_MD5_128",
    7: "AUTH_HMAC_SHA1_160",
    8: "AUTH_AES_CMAC_96",
    12: "AUTH_HMAC_SHA2_256_128",
    13: "AUTH_HMAC_SHA2_384_192",
    14: "AUTH_HMAC_SHA2_512_256",
}

DH_GROUPS: dict[int, str] = {
    0: "NONE",
    1: "MODP_768 (Group 1)",
    2: "MODP_1024 (Group 2)",
    5: "MODP_1536 (Group 5)",
    14: "MODP_2048 (Group 14)",
    15: "MODP_3072 (Group 15)",
    16: "MODP_4096 (Group 16)",
    17: "MODP_6144 (Group 17)",
    18: "MODP_8192 (Group 18)",
    19: "ECP_256 (Group 19)",
    20: "ECP_384 (Group 20)",
    21: "ECP_521 (Group 21)",
    22: "MODP_1024_160 (Group 22)",
    23: "MODP_2048_224 (Group 23)",
    24: "MODP_2048_256 (Group 24)",
    31: "CURVE25519 (Group 31)",
    32: "CURVE448 (Group 32)",
}

IKEV1_ENCR_ALGORITHMS: dict[int, str] = {
    1: "DES_CBC",
    2: "IDEA_CBC",
    3: "BLOWFISH_CBC",
    4: "RC5_R16_B64_CBC",
    5: "3DES_CBC",
    6: "CAST_CBC",
    7: "AES_CBC",
    8: "CAMELLIA_CBC",
}

IKEV1_HASH_ALGORITHMS: dict[int, str] = {
    1: "MD5",
    2: "SHA1",
    3: "TIGER",
    4: "SHA2_256",
    5: "SHA2_384",
    6: "SHA2_512",
}

IKEV1_AUTH_METHODS: dict[int, str] = {
    1: "PSK",
    2: "DSS_SIG",
    3: "RSA_SIG",
    4: "RSA_ENC",
    5: "RSA_REV_ENC",
    64221: "HYBRID_RSA",
    65001: "XAUTH_PSK",
}

IKEV2_NOTIFY_TYPES: dict[int, str] = {
    16388: "NAT_DETECTION_SOURCE_IP",
    16389: "NAT_DETECTION_DESTINATION_IP",
    16390: "COOKIE",
    16403: "IKEV2_FRAGMENTATION_SUPPORTED",
    16404: "SIGNATURE_HASH_ALGORITHMS",
    16430: "REKEY_SA",
}

PROTOCOL_IDS: dict[int, str] = {
    1: "IKE",
    2: "AH",
    3: "ESP",
}


def dissect_udp_4500_or_500(payload: bytes, src_port: int, dst_port: int) -> dict[str, Any]:
    """Classify and dissect UDP port 500 or 4500 (NAT-T) payloads.

    Returns a dict with ``kind`` in ``{"ike", "esp", "natt_keepalive", "unknown"}``
    and parsed details when available.
    """
    if not payload:
        return {"kind": "unknown", "notes": ["Empty UDP payload"]}

    is_natt_port = src_port == 4500 or dst_port == 4500
    if is_natt_port:
        if len(payload) == 1 and payload[0] == 0xFF:
            return {"kind": "natt_keepalive", "notes": ["NAT-T keepalive packet (0xFF)"]}
        if len(payload) >= 4 and payload[:4] == b"\x00\x00\x00\x00":
            ike_payload = payload[4:]
            details = dissect_ike(ike_payload)
            if details is not None:
                details["nat_t_encapsulated"] = True
                return {"kind": "ike", "ike": details, "notes": ["IKE over NAT-T (Non-ESP marker)"]}
            return {"kind": "unknown", "notes": ["NAT-T Non-ESP marker with invalid IKE header"]}
        # Otherwise UDP-encapsulated ESP (first 4 bytes SPI, next 4 bytes Sequence)
        if len(payload) >= 8:
            spi, seq = struct.unpack(">II", payload[:8])
            return {
                "kind": "esp",
                "esp": {
                    "spi": f"0x{spi:08x}",
                    "sequence_number": seq,
                    "udp_encapsulated": True,
                },
                "notes": ["UDP-encapsulated ESP (NAT-T)"],
            }
        return {"kind": "unknown", "notes": ["Truncated UDP/4500 payload"]}

    # Port 500: direct IKE
    details = dissect_ike(payload)
    if details is not None:
        details["nat_t_encapsulated"] = False
        return {"kind": "ike", "ike": details, "notes": []}
    return {"kind": "unknown", "notes": ["Unrecognized UDP/500 payload"]}


def dissect_ike(payload: bytes) -> dict[str, Any] | None:
    """Parse an IKEv1 or IKEv2 packet header and unencrypted negotiation payloads."""
    if len(payload) < 28:
        return None

    init_spi = payload[0:8].hex()
    resp_spi = payload[8:16].hex()
    next_payload = payload[16]
    version_byte = payload[17]
    major_version = (version_byte >> 4) & 0x0F
    minor_version = version_byte & 0x0F
    exchange_type = payload[18]
    flags = payload[19]
    message_id, declared_length = struct.unpack(">II", payload[20:28])

    if major_version not in (1, 2):
        return None

    version_label = f"IKEv{major_version}"
    if major_version == 2:
        exchange_name = IKEV2_EXCHANGE_TYPES.get(exchange_type, f"Exchange-{exchange_type}")
        is_encrypted = exchange_type in (35, 36, 37) and next_payload == 46
        is_initiator = bool(flags & 0x08)
        is_response = bool(flags & 0x20)
    else:
        exchange_name = IKEV1_EXCHANGE_TYPES.get(exchange_type, f"Exchange-{exchange_type}")
        is_encrypted = bool(flags & 0x01)
        is_initiator = None
        is_response = None

    result: dict[str, Any] = {
        "version": version_label,
        "major_version": major_version,
        "minor_version": minor_version,
        "initiator_spi": init_spi,
        "responder_spi": resp_spi,
        "exchange_type_id": exchange_type,
        "exchange_type": exchange_name,
        "flags": flags,
        "is_encrypted": is_encrypted,
        "is_initiator": is_initiator,
        "is_response": is_response,
        "message_id": message_id,
        "declared_length": declared_length,
        "proposals": [],
        "notifies": [],
        "vendor_ids_count": 0,
        "has_nat_detection": False,
        "ke_dh_group": None,
    }

    if is_encrypted:
        return result

    bounded_end = min(len(payload), declared_length) if declared_length >= 28 else len(payload)
    offset = 28
    current_payload = next_payload
    visited = 0

    while current_payload != 0 and offset + 4 <= bounded_end and visited < 64:
        visited += 1
        np_next = payload[offset]
        payload_len = struct.unpack(">H", payload[offset + 2 : offset + 4])[0]
        if payload_len < 4 or offset + payload_len > bounded_end:
            break
        body = payload[offset + 4 : offset + payload_len]

        if major_version == 2:
            if current_payload == 33:  # SA
                result["proposals"].extend(_parse_ikev2_sa(body))
            elif current_payload == 34 and len(body) >= 4:  # KE
                dh_num = struct.unpack(">H", body[0:2])[0]
                result["ke_dh_group"] = DH_GROUPS.get(dh_num, f"DH_GROUP_{dh_num}")
            elif current_payload == 41 and len(body) >= 4:  # Notify
                notify_type = struct.unpack(">H", body[2:4])[0]
                notify_name = IKEV2_NOTIFY_TYPES.get(notify_type, f"NOTIFY_{notify_type}")
                result["notifies"].append(notify_name)
                if notify_type in (16388, 16389):
                    result["has_nat_detection"] = True
            elif current_payload == 43:  # Vendor ID
                result["vendor_ids_count"] += 1
        else:
            if current_payload == 1:  # IKEv1 SA
                result["proposals"].extend(_parse_ikev1_sa(body))
            elif current_payload == 13:  # Vendor ID
                result["vendor_ids_count"] += 1
            elif current_payload == 11 and len(body) >= 8:  # Notify
                notify_type = struct.unpack(">H", body[6:8])[0]
                result["notifies"].append(f"IKEV1_NOTIFY_{notify_type}")

        current_payload = np_next
        offset += payload_len

    return result


def _parse_ikev2_sa(body: bytes) -> list[dict[str, Any]]:
    proposals: list[dict[str, Any]] = []
    offset = 0
    while offset + 8 <= len(body):
        last_sub = body[offset]
        prop_len = struct.unpack(">H", body[offset + 2 : offset + 4])[0]
        if prop_len < 8 or offset + prop_len > len(body):
            break
        prop_num = body[offset + 4]
        proto_id = body[offset + 5]
        spi_size = body[offset + 6]
        num_transforms = body[offset + 7]

        prop_end = offset + prop_len
        t_offset = offset + 8 + spi_size
        transforms: dict[str, list[str]] = {
            "encryption": [],
            "prf": [],
            "integrity": [],
            "dh_group": [],
            "esn": [],
        }

        for _ in range(num_transforms):
            if t_offset + 8 > prop_end:
                break
            t_len = struct.unpack(">H", body[t_offset + 2 : t_offset + 4])[0]
            if t_len < 8 or t_offset + t_len > prop_end:
                break
            t_type = body[t_offset + 4]
            t_id = struct.unpack(">H", body[t_offset + 6 : t_offset + 8])[0]
            key_bits = _parse_ike_key_length(body[t_offset + 8 : t_offset + t_len])

            if t_type == 1:
                name = IKEV2_ENCR_ALGORITHMS.get(t_id, f"ENCR_{t_id}")
                if key_bits:
                    name = f"{name}-{key_bits}"
                transforms["encryption"].append(name)
            elif t_type == 2:
                transforms["prf"].append(IKEV2_PRF_ALGORITHMS.get(t_id, f"PRF_{t_id}"))
            elif t_type == 3:
                transforms["integrity"].append(IKEV2_INTEG_ALGORITHMS.get(t_id, f"INTEG_{t_id}"))
            elif t_type == 4:
                transforms["dh_group"].append(DH_GROUPS.get(t_id, f"DH_GROUP_{t_id}"))
            elif t_type == 5:
                transforms["esn"].append("ESN" if t_id == 1 else "NO_ESN")

            t_offset += t_len

        proposals.append(
            {
                "proposal_number": prop_num,
                "protocol": PROTOCOL_IDS.get(proto_id, f"PROTO_{proto_id}"),
                "transforms": transforms,
            }
        )
        offset += prop_len
        if last_sub == 0:
            break
    return proposals


def _parse_ikev1_sa(body: bytes) -> list[dict[str, Any]]:
    if len(body) < 8:
        return []
    # DOI (4 bytes) + Situation (4 bytes)
    offset = 8
    proposals: list[dict[str, Any]] = []
    while offset + 8 <= len(body):
        next_prop = body[offset]
        prop_len = struct.unpack(">H", body[offset + 2 : offset + 4])[0]
        if prop_len < 8 or offset + prop_len > len(body):
            break
        prop_num = body[offset + 4]
        proto_id = body[offset + 5]
        spi_size = body[offset + 6]
        num_transforms = body[offset + 7]

        prop_end = offset + prop_len
        t_offset = offset + 8 + spi_size
        transforms: dict[str, list[Any]] = {
            "encryption": [],
            "integrity": [],
            "prf": [],
            "dh_group": [],
            "auth_method": [],
            "lifetime_seconds": [],
        }

        for _ in range(num_transforms):
            if t_offset + 8 > prop_end:
                break
            t_len = struct.unpack(">H", body[t_offset + 2 : t_offset + 4])[0]
            if t_len < 8 or t_offset + t_len > prop_end:
                break
            attrs = _parse_ikev1_attributes(body[t_offset + 8 : t_offset + t_len])
            encr_id = attrs.get("encr_id")
            if encr_id is not None:
                encr_name = IKEV1_ENCR_ALGORITHMS.get(encr_id, f"ENCR_{encr_id}")
                if attrs.get("key_bits"):
                    encr_name = f"{encr_name}-{attrs['key_bits']}"
                transforms["encryption"].append(encr_name)
            if "hash_id" in attrs:
                transforms["integrity"].append(
                    IKEV1_HASH_ALGORITHMS.get(attrs["hash_id"], f"HASH_{attrs['hash_id']}")
                )
            if "dh_id" in attrs:
                transforms["dh_group"].append(
                    DH_GROUPS.get(attrs["dh_id"], f"DH_GROUP_{attrs['dh_id']}")
                )
            if "auth_id" in attrs:
                transforms["auth_method"].append(
                    IKEV1_AUTH_METHODS.get(attrs["auth_id"], f"AUTH_{attrs['auth_id']}")
                )
            if "life_seconds" in attrs:
                transforms["lifetime_seconds"].append(attrs["life_seconds"])

            t_offset += t_len

        proposals.append(
            {
                "proposal_number": prop_num,
                "protocol": PROTOCOL_IDS.get(proto_id, f"PROTO_{proto_id}"),
                "transforms": transforms,
            }
        )
        offset += prop_len
        if next_prop == 0:
            break
    return proposals


def _parse_ike_key_length(attr_bytes: bytes) -> int | None:
    offset = 0
    while offset + 4 <= len(attr_bytes):
        raw_type, val_or_len = struct.unpack(">HH", attr_bytes[offset : offset + 4])
        is_tv = bool(raw_type & 0x8000)
        attr_type = raw_type & 0x7FFF
        if is_tv:
            if attr_type == 14:
                return val_or_len
            offset += 4
        else:
            if offset + 4 + val_or_len > len(attr_bytes):
                break
            offset += 4 + val_or_len
    return None


def _parse_ikev1_attributes(attr_bytes: bytes) -> dict[str, int]:
    parsed: dict[str, int] = {}
    offset = 0
    life_type: int | None = None
    while offset + 4 <= len(attr_bytes):
        raw_type, val_or_len = struct.unpack(">HH", attr_bytes[offset : offset + 4])
        is_tv = bool(raw_type & 0x8000)
        attr_type = raw_type & 0x7FFF
        if is_tv:
            val = val_or_len
            offset += 4
        else:
            if offset + 4 + val_or_len > len(attr_bytes):
                break
            val_bytes = attr_bytes[offset + 4 : offset + 4 + val_or_len]
            val = int.from_bytes(val_bytes, "big") if val_bytes else 0
            offset += 4 + val_or_len

        if attr_type == 1:
            parsed["encr_id"] = val
        elif attr_type == 2:
            parsed["hash_id"] = val
        elif attr_type == 3:
            parsed["auth_id"] = val
        elif attr_type == 4:
            parsed["dh_id"] = val
        elif attr_type == 11:
            life_type = val
        elif attr_type == 12 and (life_type in (None, 1)):
            parsed["life_seconds"] = val
        elif attr_type == 14:
            parsed["key_bits"] = val
    return parsed
