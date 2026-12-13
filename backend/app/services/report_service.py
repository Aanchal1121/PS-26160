"""Report generation and managed storage service."""

from __future__ import annotations

from pathlib import Path

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.reporting.render import render_html_report
from app.schemas.analysis import AnalysisSummaryOut
from app.schemas.finding import FindingOut


def generate_and_save_report(
    analysis_id: str,
    summary: AnalysisSummaryOut,
    findings: list[FindingOut],
    sha256: str,
    settings: Settings,
) -> Path:
    """Render HTML report and store it inside the managed reports directory."""
    settings.ensure_directories()
    target = (settings.report_dir / f"{analysis_id}.html").resolve()
    report_root = settings.report_dir.resolve()
    if report_root not in target.parents:
        raise AppError(ErrorCode.ANALYSIS_FAILED, "Invalid report output path.")

    html = render_html_report(summary=summary, findings=findings, sha256=sha256)
    target.write_text(html, encoding="utf-8")
    return target
