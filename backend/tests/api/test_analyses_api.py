"""API tests for health, upload validation, retrieval, deletion, and error handling."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings


def test_health_endpoint(test_client: TestClient) -> None:
    resp = test_client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["api_version"] == "v1"
    assert body["ml_model_available"] is False


def test_upload_rejects_invalid_extension(test_client: TestClient) -> None:
    resp = test_client.post(
        "/api/v1/analyses",
        files={"file": ("notes.txt", b"hello world", "text/plain")},
    )
    assert resp.status_code == 400
    assert resp.json()["error_code"] == "INVALID_FILE_TYPE"


def test_upload_rejects_empty_file(test_client: TestClient) -> None:
    resp = test_client.post(
        "/api/v1/analyses",
        files={"file": ("empty.pcap", b"", "application/octet-stream")},
    )
    assert resp.status_code == 400
    assert resp.json()["error_code"] == "EMPTY_CAPTURE"


def test_upload_rejects_oversized_file(test_client: TestClient, test_settings: Settings) -> None:
    oversized = b"\x00" * (test_settings.max_upload_size_bytes + 10)
    resp = test_client.post(
        "/api/v1/analyses",
        files={"file": ("big.pcap", oversized, "application/octet-stream")},
    )
    assert resp.status_code == 413
    assert resp.json()["error_code"] == "FILE_TOO_LARGE"


def test_upload_rejects_malformed_capture(test_client: TestClient) -> None:
    resp = test_client.post(
        "/api/v1/analyses",
        files={"file": ("corrupt.pcap", b"not-a-pcap-file-at-all-1234567890", "application/octet-stream")},
    )
    assert resp.status_code == 400
    assert resp.json()["error_code"] == "UNSUPPORTED_CAPTURE"


def test_path_traversal_filename_is_sanitized_and_delete_cleans_artifacts(
    test_client: TestClient,
    test_settings: Settings,
    samples_dir: Path,
) -> None:
    sample_bytes = (samples_dir / "ikev2_aes_gcm_strong.pcap").read_bytes()
    resp = test_client.post(
        "/api/v1/analyses",
        files={"file": ("../../etc/passwd/../../../evil.pcap", sample_bytes, "application/octet-stream")},
        data={"label": "Traversal Test"},
    )
    assert resp.status_code == 201
    meta = resp.json()
    analysis_id = meta["analysis_id"]
    assert "/" not in meta["original_filename"]
    assert "\\" not in meta["original_filename"]
    assert ".." not in meta["original_filename"]
    assert (test_settings.upload_dir / f"{analysis_id}.pcap").is_file()
    assert (test_settings.report_dir / f"{analysis_id}.html").is_file()

    # Delete and confirm cleanup
    del_resp = test_client.delete(f"/api/v1/analyses/{analysis_id}")
    assert del_resp.status_code == 204
    assert not (test_settings.upload_dir / f"{analysis_id}.pcap").exists()
    assert not (test_settings.report_dir / f"{analysis_id}.html").exists()

    get_resp = test_client.get(f"/api/v1/analyses/{analysis_id}")
    assert get_resp.status_code == 404
    assert get_resp.json()["error_code"] == "ANALYSIS_NOT_FOUND"


def test_demo_samples_and_demo_analysis_endpoint(test_client: TestClient) -> None:
    samples_resp = test_client.get("/api/v1/analyses/samples")
    assert samples_resp.status_code == 200
    samples = samples_resp.json()["samples"]
    assert len(samples) >= 3

    demo_resp = test_client.post("/api/v1/analyses/demo?sample_name=ikev1_weak_des_dh2.pcap")
    assert demo_resp.status_code == 201
    demo_meta = demo_resp.json()
    assert demo_meta["status"] == "completed"

    summary_resp = test_client.get(f"/api/v1/analyses/{demo_meta['analysis_id']}/summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert "192.0.2.11" in summary["capture"]["source_ips"]
    assert "198.51.100.21" in summary["capture"]["destination_ips"]

    findings_resp = test_client.get(f"/api/v1/analyses/{demo_meta['analysis_id']}/findings")
    assert findings_resp.status_code == 200
    bases = {f["assessment_status"] for f in findings_resp.json()["findings"]}
    assert {"Observed", "Inferred", "Not Evaluated"}.issubset(bases)
