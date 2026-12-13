"""HTML report rendering using Jinja2 with strict autoescaping."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.schemas.analysis import AnalysisSummaryOut
from app.schemas.finding import FindingOut

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def render_html_report(
    summary: AnalysisSummaryOut,
    findings: list[FindingOut],
    sha256: str,
) -> str:
    """Render the technical assessment HTML report from stored analysis results."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return template.render(
        summary=summary,
        findings=findings,
        sha256=sha256,
        generated_at=generated_at,
    )
