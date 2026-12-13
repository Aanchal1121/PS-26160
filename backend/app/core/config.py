"""Application settings loaded from environment variables with safe defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent
load_dotenv(PROJECT_ROOT / ".env")
load_dotenv(BACKEND_DIR / ".env")


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_path(raw: str | None, default: Path) -> Path:
    if not raw:
        return default
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    return (BACKEND_DIR / candidate).resolve()


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings."""

    app_name: str = field(default_factory=lambda: os.getenv("APP_NAME", "IPsec VPN Protocol Analyzer"))
    app_env: str = field(default_factory=lambda: os.getenv("APP_ENV", "development"))
    api_v1_prefix: str = field(default_factory=lambda: os.getenv("API_V1_PREFIX", "/api/v1"))
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL",
            f"sqlite:///{(BACKEND_DIR / 'ipsec_analyzer.db').as_posix()}",
        )
    )
    storage_dir: Path = field(
        default_factory=lambda: _resolve_path(os.getenv("STORAGE_DIR"), PROJECT_ROOT / "storage")
    )
    upload_dir: Path = field(
        default_factory=lambda: _resolve_path(os.getenv("UPLOAD_DIR"), PROJECT_ROOT / "storage" / "uploads")
    )
    report_dir: Path = field(
        default_factory=lambda: _resolve_path(os.getenv("REPORT_DIR"), PROJECT_ROOT / "storage" / "reports")
    )
    max_upload_size_bytes: int = field(
        default_factory=lambda: int(os.getenv("MAX_UPLOAD_SIZE_MB", "50")) * 1024 * 1024
    )
    allowed_extensions: tuple[str, ...] = (".pcap", ".pcapng")
    analysis_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "60"))
    )
    parser_backend: str = field(default_factory=lambda: os.getenv("PARSER_BACKEND", "auto"))
    tshark_path: str = field(default_factory=lambda: os.getenv("TSHARK_PATH", "tshark"))
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            origin.strip()
            for origin in os.getenv(
                "CORS_ORIGINS",
                "http://localhost:5173,http://127.0.0.1:5173",
            ).split(",")
            if origin.strip()
        )
    )
    ml_enabled: bool = field(default_factory=lambda: _parse_bool(os.getenv("ML_ENABLED"), True))
    ml_model_path: Path = field(
        default_factory=lambda: _resolve_path(
            os.getenv("ML_MODEL_PATH"),
            PROJECT_ROOT / "data" / "models" / "traffic_classifier.joblib",
        )
    )
    ml_confidence_threshold: float = field(
        default_factory=lambda: float(os.getenv("ML_CONFIDENCE_THRESHOLD", "0.55"))
    )

    def ensure_directories(self) -> None:
        """Create required runtime directories if they do not exist."""
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.report_dir.mkdir(parents=True, exist_ok=True)


def get_settings() -> Settings:
    """Return a fresh Settings instance reflecting current environment variables."""
    return Settings()
