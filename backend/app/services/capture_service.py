"""Safe capture upload intake, sanitization, hashing, and deletion."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from fastapi import UploadFile

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class StoredCapture:
    """Metadata of a safely persisted capture file."""

    analysis_id: str
    display_filename: str
    stored_path: Path
    sha256: str
    file_size: int


def sanitize_display_filename(raw_filename: str | None) -> str:
    """Strip any directory components and unsafe characters for display-only metadata."""
    if not raw_filename:
        return "capture.pcap"
    # Handle both POSIX and Windows separators regardless of server OS.
    basename = raw_filename.replace("\\", "/").split("/")[-1].strip()
    cleaned = _SAFE_NAME_RE.sub("_", basename).strip("._")
    return (cleaned or "capture.pcap")[:255]


async def save_uploaded_capture(upload: UploadFile, settings: Settings) -> StoredCapture:
    """Validate extension, non-empty content, and max upload size before saving safely."""
    settings.ensure_directories()
    display_name = sanitize_display_filename(upload.filename)
    ext = Path(display_name).suffix.lower()
    if ext not in settings.allowed_extensions:
        raise AppError(
            ErrorCode.INVALID_FILE_TYPE,
            f"Unsupported file extension '{ext or 'none'}'. Allowed types: {', '.join(settings.allowed_extensions)}.",
        )

    analysis_id = uuid.uuid4().hex
    target_path = (settings.upload_dir / f"{analysis_id}{ext}").resolve()
    upload_root = settings.upload_dir.resolve()
    if upload_root not in target_path.parents:
        raise AppError(ErrorCode.ANALYSIS_FAILED, "Resolved storage path failed safety validation.")

    hasher = hashlib.sha256()
    total_size = 0
    chunk_size = 1024 * 1024

    try:
        with target_path.open("wb") as handle:
            while True:
                chunk = await upload.read(chunk_size)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > settings.max_upload_size_bytes:
                    raise AppError(
                        ErrorCode.FILE_TOO_LARGE,
                        f"Upload exceeds maximum allowed size of {settings.max_upload_size_bytes // (1024 * 1024)} MB.",
                        status_code=413,
                    )
                hasher.update(chunk)
                handle.write(chunk)
    except AppError:
        delete_file_if_exists(target_path)
        raise
    except Exception as exc:
        delete_file_if_exists(target_path)
        raise AppError(ErrorCode.ANALYSIS_FAILED, "Failed to store uploaded capture file.") from exc
    finally:
        await upload.close()

    if total_size == 0:
        delete_file_if_exists(target_path)
        raise AppError(ErrorCode.EMPTY_CAPTURE, "Uploaded capture file is empty.")

    return StoredCapture(
        analysis_id=analysis_id,
        display_filename=display_name,
        stored_path=target_path,
        sha256=hasher.hexdigest(),
        file_size=total_size,
    )


def copy_sample_capture(sample_path: Path, settings: Settings) -> StoredCapture:
    """Copy a built-in sanitized sample capture into managed upload storage."""
    settings.ensure_directories()
    if not sample_path.is_file():
        raise AppError(ErrorCode.ANALYSIS_NOT_FOUND, f"Sample capture '{sample_path.name}' not found.", status_code=404)

    display_name = sanitize_display_filename(sample_path.name)
    ext = Path(display_name).suffix.lower()
    analysis_id = uuid.uuid4().hex
    target_path = (settings.upload_dir / f"{analysis_id}{ext}").resolve()

    raw = sample_path.read_bytes()
    if not raw:
        raise AppError(ErrorCode.EMPTY_CAPTURE, "Sample capture file is empty.")

    target_path.write_bytes(raw)
    return StoredCapture(
        analysis_id=analysis_id,
        display_filename=display_name,
        stored_path=target_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        file_size=len(raw),
    )


def delete_file_if_exists(path_str: str | Path | None) -> None:
    """Safely remove a managed runtime artifact if present."""
    if not path_str:
        return
    try:
        path = Path(path_str)
        if path.is_file():
            os.remove(path)
    except OSError:
        pass
