"""Combines all API v1 routers."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import analyses, findings, health, reports

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(analyses.router)
api_router.include_router(findings.router)
api_router.include_router(reports.router)
