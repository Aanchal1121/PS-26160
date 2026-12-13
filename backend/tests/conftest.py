"""Shared pytest fixtures for unit, API, and integration tests."""

from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.session import Base, create_db_engine, create_session_factory
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Return isolated runtime settings pointing to temporary storage and DB."""
    storage_dir = tmp_path / "storage"
    upload_dir = storage_dir / "uploads"
    report_dir = storage_dir / "reports"
    db_path = tmp_path / "test.db"
    settings = Settings(
        app_env="test",
        database_url=f"sqlite:///{db_path.as_posix()}",
        storage_dir=storage_dir,
        upload_dir=upload_dir,
        report_dir=report_dir,
        max_upload_size_bytes=2 * 1024 * 1024,
        ml_enabled=True,
        ml_model_path=tmp_path / "nonexistent_model.joblib",
    )
    settings.ensure_directories()
    return settings


@pytest.fixture()
def test_client(test_settings: Settings) -> Generator[TestClient, None, None]:
    """Provide an isolated FastAPI TestClient backed by a fresh SQLite DB."""
    engine = create_db_engine(test_settings.database_url)
    Base.metadata.create_all(bind=engine)
    SessionTesting = create_session_factory(test_settings.database_url)

    app = create_app(test_settings)

    def override_get_db() -> Generator[Session, None, None]:
        db = SessionTesting()
        try:
            yield db
        finally:
            db.close()

    from app.api import deps

    app.dependency_overrides[deps.get_db] = override_get_db
    app.dependency_overrides[deps.get_app_settings] = lambda: test_settings

    with TestClient(app) as client:
        yield client

    engine.dispose()


@pytest.fixture()
def samples_dir() -> Path:
    """Return the repository data/samples directory."""
    return Path(__file__).resolve().parents[2] / "data" / "samples"
