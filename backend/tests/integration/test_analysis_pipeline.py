"""End-to-end integration tests from capture upload to HTML report generation."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient


def test_full_pipeline_on_all_sample_captures_and_html_escaping(
    test_client: TestClient,
    samples_dir: Path,
) -> None:
    samples = [
        ("ikev2_aes_gcm_strong.pcap", "low", "<script>alert('xss')</script>"),
        ("ikev1_weak_des_dh2.pcap", "critical", "Weak Lab Run"),
        ("esp_only_capture.pcapng", "low", "ESP Only PCAPNG"),
    ]

    for filename, expected_risk, label in samples:
        payload = (samples_dir / filename).read_bytes()
        upload_resp = test_client.post(
            "/api/v1/analyses",
            files={"file": (filename, payload, "application/octet-stream")},
            data={"label": label},
        )
        assert upload_resp.status_code == 201
        analysis_id = upload_resp.json()["analysis_id"]

        summary_resp = test_client.get(f"/api/v1/analyses/{analysis_id}/summary")
        assert summary_resp.status_code == 200
        summary = summary_resp.json()
        assert summary["status"] == "completed"
        assert summary["security"]["risk_level"] == expected_risk
        assert summary["ml"]["available"] is False

        findings_resp = test_client.get(f"/api/v1/analyses/{analysis_id}/findings")
        assert findings_resp.status_code == 200
        assert findings_resp.json()["total"] >= 1

        traffic_resp = test_client.get(f"/api/v1/analyses/{analysis_id}/traffic")
        assert traffic_resp.status_code == 200
        traffic = traffic_resp.json()
        assert traffic["total_packets"] == summary["capture"]["packet_count"]
        assert len(traffic["flows"]) >= 1

        report_resp = test_client.get(f"/api/v1/analyses/{analysis_id}/report")
        assert report_resp.status_code == 200
        html = report_resp.text
        assert "IPsec VPN Security Assessment Report" in html
        assert "<script>alert('xss')</script>" not in html
        if "<script>" in label:
            assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html

    list_resp = test_client.get("/api/v1/analyses")
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 3
