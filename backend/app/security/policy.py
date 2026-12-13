"""Centralized, versioned security assessment policy and scoring configuration."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SecurityPolicy:
    """Versioned rule thresholds and scoring parameters."""

    policy_version: str = "1.0.0"
    rule_version: str = "1.0.0"
    methodology_version: str = "1.0.0"

    # Algorithm classification tokens (matched with word/separator boundaries)
    null_encryption_tokens: tuple[str, ...] = ("NULL",)
    critical_weak_encryption_tokens: tuple[str, ...] = ("DES_IV64", "DES_IV32", "DES_CBC", "DES")
    weak_encryption_tokens: tuple[str, ...] = ("3DES", "3IDEA", "BLOWFISH", "RC5", "IDEA", "CAST")
    weak_integrity_tokens: tuple[str, ...] = ("MD5", "SHA1", "SHA-1", "DES_MAC", "NONE")

    # Diffie-Hellman / key exchange groups (exact group labels or MODP bit-lengths)
    weak_dh_tokens: tuple[str, ...] = ("MODP_768", "MODP_1024", "MODP_1536", "(GROUP 1)", "(GROUP 2)", "(GROUP 5)", "NONE")

    # SA Lifetime policy bounds (seconds)
    min_sa_lifetime_seconds: int = 300
    max_sa_lifetime_seconds: int = 86400  # 24 hours

    # Metadata exposure thresholds
    high_packet_size_uniformity_std: float = 12.0
    min_packets_for_pattern_check: int = 20

    # Scoring penalties by severity (confirmed findings)
    severity_penalties: dict[str, int] = field(
        default_factory=lambda: {
            "critical": 30,
            "high": 20,
            "medium": 10,
            "low": 4,
            "info": 0,
        }
    )
    potential_multiplier: float = 0.5
    max_penalty_per_rule: int = 30
    max_total_penalty: int = 100

    # Evidence coverage threshold for provisional vs complete score status
    provisional_coverage_threshold: float = 0.70
    key_evidence_fields: tuple[str, ...] = (
        "ike.version",
        "ike.encryption_algorithm",
        "ike.integrity_algorithm",
        "ike.dh_group",
        "ipsec.pfs_enabled",
        "ipsec.replay_protection",
    )


DEFAULT_POLICY = SecurityPolicy()
