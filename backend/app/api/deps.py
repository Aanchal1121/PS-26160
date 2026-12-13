"""Shared FastAPI dependencies."""

from __future__ import annotations

from app.core.config import Settings, get_settings
from app.db.session import get_db

__all__ = ["get_db", "get_app_settings"]


def get_app_settings() -> Settings:
    """Return runtime application settings."""
    return get_settings()
