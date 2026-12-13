"""Top-level analysis job orchestration, persistence, and retrieval."""

from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import UploadFile
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import PROJECT_ROOT, Settings
from app.core.errors import AppError, ErrorCode
from app.core.logging_config import get_logger
from app.db.models import Analysis, Finding, ModelRun, ProtocolObservation, TrafficSummary, utc_now
from app.schemas.analysis import (
    AnalysisListResponse,
    AnalysisMetadataOut,
    AnalysisSummaryOut,
    CaptureOverviewOut,
    MLResultOut,
    SampleCaptureOut,
    SampleListResponse,
    SecurityScoreOut,
)
from app.schemas.finding import FindingOut, FindingsListResponse
from app.schemas.protocol import EvidenceRef, ProtocolObservationOut
from app.schemas.traffic import TrafficSummaryOut
from app.services.assessment_service import run_assessment
from app.services.capture_service import StoredCapture, copy_sample_capture, delete_file_if_exists, save_uploaded_capture
from app.services.protocol_service import run_protocol_analysis
from app.services.report_service import generate_and_save_report

logger = get_logger(__name__)

SAMPLE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "ikev1_weak_des_dh2.pcap": (
        "Weak IKEv1 Aggressive Mode + DES + DH2",
        "Legacy IKEv1 Aggressive Mode negotiating DES, MD5, DH Group 2, 48h lifetime, plus adjacent cleartext HTTP.",
    ),
    "ikev2_aes_gcm_strong.pcap": (
        "Strong IKEv2 AES-GCM-256 + DH14",
        "Modern IKEv2 IKE_SA_INIT negotiating AES-GCM-256, PRF-SHA256, and MODP-2048 followed by ESP traffic.",
    ),
    "esp_only_capture.pcapng": (
        "Encrypted ESP-Only NAT-T (PCAPNG)",
        "UDP/4500 encapsulated ESP without visible IKE handshake, showing Not Evaluated gaps and provisional scoring.",
    ),
}


def list_sample_captures() -> SampleListResponse:
    """List built-in sanitized sample captures in data/samples/."""
    samples_dir = PROJECT_ROOT / "data" / "samples"
    items: list[SampleCaptureOut] = []
    if samples_dir.is_dir():
        for path in sorted(samples_dir.iterdir()):
            if path.is_file() and path.suffix.lower() in (".pcap", ".pcapng"):
                title, desc = SAMPLE_DESCRIPTIONS.get(
                    path.name,
                    (path.name, "Sanitized sample capture for demonstration."),
                )
                items.append(
                    SampleCaptureOut(
                        filename=path.name,
                        title=title,
                        description=desc,
                        file_size=path.stat().st_size,
                    )
                )
    return SampleListResponse(samples=items)


def run_demo_analysis(
    db: Session,
    settings: Settings,
    sample_name: str = "ikev1_weak_des_dh2.pcap",
) -> AnalysisMetadataOut:
    """Execute the full real analysis pipeline on a built-in sanitized sample capture."""
    safe_name = Path(sample_name).name
    samples_dir = (PROJECT_ROOT / "data" / "samples").resolve()
    sample_path = (samples_dir / safe_name).resolve()
    if samples_dir not in sample_path.parents or not sample_path.is_file():
        raise AppError(ErrorCode.ANALYSIS_NOT_FOUND, f"Demo sample '{safe_name}' not found.", status_code=404)

    stored = copy_sample_capture(sample_path, settings)
    title, _desc = SAMPLE_DESCRIPTIONS.get(safe_name, (safe_name, ""))
    return _execute_analysis(
        db=db,
        stored=stored,
        settings=settings,
        label=f"Demo: {title}",
        notes="Generated via built-in sanitized sample capture.",
        lab_config=None,
    )


async def create_and_run_analysis(
    db: Session,
    upload: UploadFile,
    settings: Settings,
    label: str | None = None,
    notes: str | None = None,
    lab_config: dict[str, Any] | None = None,
) -> AnalysisMetadataOut:
    """Validate upload, persist analysis job, execute pipeline, and store outputs."""
    stored = await save_uploaded_capture(upload, settings)
    return _execute_analysis(
        db=db,
        stored=stored,
        settings=settings,
        label=label,
        notes=notes,
        lab_config=lab_config,
    )


def _execute_analysis(
    db: Session,
    stored: StoredCapture,
    settings: Settings,
    label: str | None,
    notes: str | None,
    lab_config: dict[str, Any] | None,
) -> AnalysisMetadataOut:
    """Shared pipeline execution for uploaded and demo captures."""
    start_time = time.perf_counter()

    analysis = Analysis(
        id=stored.analysis_id,
        original_filename=stored.display_filename,
        label=label.strip()[:120] if label and label.strip() else None,
        notes=notes.strip()[:2000] if notes and notes.strip() else None,
        stored_path=str(stored.stored_path),
        sha256=stored.sha256,
        file_size=stored.file_size,
        status="running",
    )
    db.add(analysis)
    db.commit()

    try:
        protocol_res = run_protocol_analysis(
            capture_path=stored.stored_path,
            analysis_id=analysis.id,
            settings=settings,
            lab_config=lab_config,
        )
        assessment = run_assessment(protocol_res, settings)

        analysis.parser_version = protocol_res.parsed.parser_version
        analysis.score = assessment.security_score.score
        analysis.risk_level = assessment.security_score.risk_level
        analysis.score_status = assessment.security_score.score_status
        analysis.evidence_coverage = assessment.security_score.evidence_coverage
        analysis.methodology_json = assessment.security_score.model_dump_json()

        for obs in protocol_res.observations:
            db.add(
                ProtocolObservation(
                    analysis_id=analysis.id,
                    field=obs.field,
                    value_json=json.dumps(obs.value),
                    status=obs.status,
                    source=obs.source,
                    evidence_json=json.dumps([e.model_dump() for e in obs.evidence]),
                )
            )

        for finding in assessment.findings:
            db.add(
                Finding(
                    finding_uid=finding.finding_id,
                    analysis_id=analysis.id,
                    rule_id=finding.rule_id,
                    severity=finding.severity,
                    status=finding.status,
                    assessment_status=finding.assessment_status,
                    confidence_score=finding.confidence_score,
                    title=finding.title,
                    description=finding.description,
                    recommendation=finding.recommendation,
                    evidence_json=json.dumps([e.model_dump() for e in finding.evidence_refs]),
                    rule_version=finding.rule_version,
                )
            )

        db.add(
            TrafficSummary(
                analysis_id=analysis.id,
                summary_json=json.dumps(protocol_res.traffic_summary),
            )
        )

        db.add(
            ModelRun(
                analysis_id=analysis.id,
                model_name=assessment.ml_result.model_name or "none",
                model_version=assessment.ml_result.model_version or "none",
                prediction_json=assessment.ml_result.model_dump_json(),
                metrics_reference=json.dumps(assessment.ml_metrics) if assessment.ml_metrics else None,
            )
        )

        analysis.status = "completed"
        analysis.completed_at = utc_now()
        db.commit()
        db.refresh(analysis)

        # Render HTML report using the exact stored summary & findings
        summary = get_analysis_summary(db, analysis.id)
        findings_res = get_analysis_findings(db, analysis.id)
        report_path = generate_and_save_report(
            analysis_id=analysis.id,
            summary=summary,
            findings=findings_res.findings,
            sha256=analysis.sha256,
            settings=settings,
        )
        analysis.report_path = str(report_path)
        db.commit()
        db.refresh(analysis)

        elapsed = round(time.perf_counter() - start_time, 3)
        logger.info(
            "analysis_id=%s status=completed duration_s=%s parser=%s packets=%s",
            analysis.id,
            elapsed,
            analysis.parser_version,
            protocol_res.traffic_summary.get("total_packets", 0),
        )
        return _to_metadata_out(analysis)

    except AppError as exc:
        db.rollback()
        _mark_failed(db, analysis.id, exc.error_code.value, exc.message)
        logger.warning(
            "analysis_id=%s status=failed error_code=%s duration_s=%s",
            analysis.id,
            exc.error_code.value,
            round(time.perf_counter() - start_time, 3),
        )
        raise
    except Exception as exc:
        db.rollback()
        _mark_failed(db, analysis.id, ErrorCode.ANALYSIS_FAILED.value, "Analysis execution failed.")
        logger.exception("analysis_id=%s status=failed error_type=%s", analysis.id, type(exc).__name__)
        raise AppError(ErrorCode.ANALYSIS_FAILED, "Analysis failed while inspecting capture.", status_code=500) from exc


def _mark_failed(db: Session, analysis_id: str, error_code: str, message: str) -> None:
    record = db.get(Analysis, analysis_id)
    if record:
        record.status = "failed"
        record.error_code = error_code
        record.error_message = message
        record.completed_at = utc_now()
        db.commit()


def _get_analysis_or_404(db: Session, analysis_id: str) -> Analysis:
    record = db.get(Analysis, analysis_id)
    if not record:
        raise AppError(ErrorCode.ANALYSIS_NOT_FOUND, f"Analysis '{analysis_id}' not found.", status_code=404)
    return record


def list_analyses(db: Session, limit: int = 50) -> AnalysisListResponse:
    stmt = select(Analysis).order_by(desc(Analysis.created_at)).limit(limit)
    rows = list(db.scalars(stmt).all())
    return AnalysisListResponse(
        total=len(rows),
        analyses=[_to_metadata_out(row) for row in rows],
    )


def get_analysis_metadata(db: Session, analysis_id: str) -> AnalysisMetadataOut:
    return _to_metadata_out(_get_analysis_or_404(db, analysis_id))


def get_analysis_summary(db: Session, analysis_id: str) -> AnalysisSummaryOut:
    record = _get_analysis_or_404(db, analysis_id)
    if record.status != "completed":
        raise AppError(
            ErrorCode.ANALYSIS_FAILED if record.status == "failed" else ErrorCode.REPORT_NOT_READY,
            f"Analysis is in '{record.status}' state.",
            status_code=409,
        )

    traffic_dict = json.loads(record.traffic_summary.summary_json) if record.traffic_summary else {}
    proto_counts = traffic_dict.get("protocol_counts", {})
    ike_count = int(proto_counts.get("IKE", 0))
    esp_count = int(proto_counts.get("ESP", 0)) + int(proto_counts.get("ESP-NAT-T", 0))
    ah_count = int(proto_counts.get("AH", 0))
    total_packets = int(traffic_dict.get("total_packets", 0))
    other_count = max(0, total_packets - ike_count - esp_count - ah_count)

    capture = CaptureOverviewOut(
        packet_count=total_packets,
        total_bytes=int(traffic_dict.get("total_bytes", 0)),
        duration_seconds=float(traffic_dict.get("duration_seconds", 0.0)),
        ip_versions=traffic_dict.get("ip_versions", []),
        source_ips=traffic_dict.get("source_ips", []),
        destination_ips=traffic_dict.get("destination_ips", []),
        ike_packets=ike_count,
        esp_packets=esp_count,
        ah_packets=ah_count,
        other_packets=other_count,
    )

    security = (
        SecurityScoreOut.model_validate_json(record.methodology_json)
        if record.methodology_json
        else SecurityScoreOut(
            score=record.score or 0,
            risk_level=(record.risk_level or "medium"),  # type: ignore[arg-type]
            score_status=(record.score_status or "provisional"),  # type: ignore[arg-type]
            evidence_coverage=record.evidence_coverage or 0.0,
            coverage_note="",
            methodology_version="1.0.0",
        )
    )

    observations = [
        ProtocolObservationOut(
            field=obs.field,
            value=json.loads(obs.value_json),
            status=obs.status,  # type: ignore[arg-type]
            source=obs.source,  # type: ignore[arg-type]
            evidence=[EvidenceRef(**item) for item in json.loads(obs.evidence_json)],
        )
        for obs in record.observations
    ]

    sev_counts = Counter(f.severity for f in record.findings)
    ml = (
        MLResultOut.model_validate_json(record.model_run.prediction_json)
        if record.model_run
        else MLResultOut(available=False, reason="Model not configured")
    )

    return AnalysisSummaryOut(
        analysis_id=record.id,
        original_filename=record.original_filename,
        label=record.label,
        status=record.status,  # type: ignore[arg-type]
        created_at=record.created_at,
        completed_at=record.completed_at,
        parser_version=record.parser_version,
        capture=capture,
        security=security,
        observations=observations,
        findings_counts=dict(sev_counts),
        ml=ml,
    )


def get_analysis_findings(
    db: Session,
    analysis_id: str,
    severity: str | None = None,
    status_filter: str | None = None,
) -> FindingsListResponse:
    record = _get_analysis_or_404(db, analysis_id)
    items: list[FindingOut] = []
    for row in record.findings:
        if severity and row.severity != severity:
            continue
        if status_filter and row.status != status_filter:
            continue
        items.append(
            FindingOut(
                finding_id=row.finding_uid,
                rule_id=row.rule_id,
                severity=row.severity,  # type: ignore[arg-type]
                status=row.status,  # type: ignore[arg-type]
                assessment_status=row.assessment_status,  # type: ignore[arg-type]
                confidence_score=row.confidence_score,
                title=row.title,
                description=row.description,
                recommendation=row.recommendation,
                evidence_refs=[EvidenceRef(**ev) for ev in json.loads(row.evidence_json)],
                rule_version=row.rule_version,
            )
        )
    return FindingsListResponse(analysis_id=analysis_id, total=len(items), findings=items)


def get_analysis_traffic(db: Session, analysis_id: str) -> TrafficSummaryOut:
    record = _get_analysis_or_404(db, analysis_id)
    if not record.traffic_summary:
        raise AppError(ErrorCode.REPORT_NOT_READY, "Traffic summary is not ready.", status_code=409)
    data = json.loads(record.traffic_summary.summary_json)
    return TrafficSummaryOut(**data)


def get_report_file(db: Session, analysis_id: str) -> Path:
    record = _get_analysis_or_404(db, analysis_id)
    if record.status != "completed" or not record.report_path:
        raise AppError(ErrorCode.REPORT_NOT_READY, "Report is not ready for this analysis.", status_code=409)
    path = Path(record.report_path)
    if not path.is_file():
        raise AppError(ErrorCode.REPORT_NOT_READY, "Report file is missing on disk.", status_code=404)
    return path


def delete_analysis(db: Session, analysis_id: str) -> None:
    record = _get_analysis_or_404(db, analysis_id)
    stored_path = record.stored_path
    report_path = record.report_path
    db.delete(record)
    db.commit()
    delete_file_if_exists(stored_path)
    delete_file_if_exists(report_path)


def _to_metadata_out(record: Analysis) -> AnalysisMetadataOut:
    return AnalysisMetadataOut(
        analysis_id=record.id,
        original_filename=record.original_filename,
        label=record.label,
        notes=record.notes,
        file_size=record.file_size,
        sha256=record.sha256,
        status=record.status,  # type: ignore[arg-type]
        created_at=record.created_at,
        completed_at=record.completed_at,
        parser_version=record.parser_version,
        error_code=record.error_code,
        error_message=record.error_message,
        score=record.score,
        risk_level=record.risk_level,
        score_status=record.score_status,
        evidence_coverage=record.evidence_coverage,
        report_ready=bool(record.report_path and Path(record.report_path).is_file()),
    )
