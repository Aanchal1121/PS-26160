"""Stable API error codes and exception mapping."""

from __future__ import annotations

from enum import Enum
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from app.core.logging_config import get_logger

logger = get_logger(__name__)


class ErrorCode(str, Enum):
    """Documented stable error codes returned to clients."""

    INVALID_FILE_TYPE = "INVALID_FILE_TYPE"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    EMPTY_CAPTURE = "EMPTY_CAPTURE"
    UNSUPPORTED_CAPTURE = "UNSUPPORTED_CAPTURE"
    PARSER_UNAVAILABLE = "PARSER_UNAVAILABLE"
    ANALYSIS_FAILED = "ANALYSIS_FAILED"
    REPORT_NOT_READY = "REPORT_NOT_READY"
    ANALYSIS_NOT_FOUND = "ANALYSIS_NOT_FOUND"
    VALIDATION_ERROR = "VALIDATION_ERROR"


class AppError(Exception):
    """Base application error carrying a safe client-facing error code and message."""

    def __init__(
        self,
        error_code: ErrorCode,
        message: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.status_code = status_code


def register_exception_handlers(app: FastAPI) -> None:
    """Attach safe exception handlers that never leak stack traces."""

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": exc.error_code.value,
                "message": exc.message,
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error_code": ErrorCode.ANALYSIS_FAILED.value,
                "message": "An internal error occurred while processing the request.",
            },
        )
