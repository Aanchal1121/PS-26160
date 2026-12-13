# Design — AI-Powered IPsec VPN Protocol Analyzer

## 1. Scope

This document defines the implemented MVP design and remaining backlog for **SIH 26160**. The current release focuses on offline `.pcap` and `.pcapng` upload analysis plus a built-in demo sample workflow. Live packet capture, real strongSwan lab datasets, trained ML artifacts, and PDF export remain pending.

## 2. User Workflow

1. Open the React dashboard at `http://127.0.0.1:5173`.
2. Either upload an authorized `.pcap`/`.pcapng` capture (optionally with label, notes, and `lab_config` JSON) or click **Run Demo Analysis** to analyze a built-in sanitized sample capture.
3. Inspect the **Security Score** card (score, risk level, `provisional`/`complete` status, evidence coverage, and "Why this score" penalty/finding breakdown) and **ML Traffic-Pattern Prediction** status.
4. Review **Packet Accounting** (`Total = IKE + ESP + AH + Other/non-IPsec`), source/destination IPs, protocol distribution pie chart, and traffic timeline bar chart.
5. Inspect **Security Findings** with Severity, Basis (`Observed` / `Inferred` / `Not Evaluated`), Confidence %, frame evidence, and exact Recommended Fix.
6. Navigate to dedicated **Results & Score**, **Findings** (filterable by severity/status), **Traffic Analysis** (flow table), and **Report** (sandboxed preview + HTML download) pages.

## 3. Core Modules

### 3.1 Capture Intake (`backend/app/services/capture_service.py`)
- Accepts `.pcap` and `.pcapng` files up to `MAX_UPLOAD_SIZE_MB` (default 50 MB).
- Sanitizes display filename (`sanitize_display_filename`), assigns a random `uuid4().hex` ID, verifies path containment inside `storage/uploads/`, computes SHA-256, and rejects empty (`0` bytes) or oversized uploads (`413 FILE_TOO_LARGE`).

### 3.2 Packet Parsing & Normalization (`backend/app/analyzer/`)
Normalized packet fields (`NormalizedPacket`):
- `frame_number`, `timestamp_epoch`, `timestamp_iso`, `packet_length`
- `src_ip`, `dst_ip`, `ip_version`, `ip_protocol`, `protocol_name`
- `src_port`, `dst_port`
- `is_ike`, `is_esp`, `is_ah`, `is_natt_keepalive`
- `ike_details`, `esp_details`, `ah_details`, `parse_notes`

### 3.3 Flow & Protocol Analysis (`flow_features.py`)
Extracts:
- `total_packets`, `total_bytes`, `duration_seconds`, `first_timestamp`, `last_timestamp`
- `ip_versions`, `source_ips`, `destination_ips`, `protocol_counts`
- `packet_size_stats` and `iat_stats` (`min`, `max`, `mean`, `std`)
- Grouped `flows` (with observed ESP/AH SPIs) and 16-bucket `timeline` series.

### 3.4 Evidence & Provenance Model (`evidence.py`)
Protocol observations carry:
- `field`, `value`, `status` (`observed`, `configured`, `inferred`, `unknown`, `not_applicable`), `source` (`pcap`, `ike_parse`, `lab_config`, `rule`, `ml_model`), and frame-level `evidence` references.
- Tunnel vs. Transport mode (`ipsec.mode`) and endpoint anti-replay enforcement (`ipsec.replay_protection`) remain `unknown` unless explicitly supplied via `lab_config`.

### 3.5 Security Rules (`backend/app/security/rules/`)
Implemented rule families (`rule_version = "1.0.0"`, `policy_version = "1.0.0"`):
1. **Algorithms (`ALG-001`, `ALG-002`):** Checks NULL, DES, 3DES/legacy block ciphers, and MD5/SHA-1/NONE integrity only when observed or configured; returns `Not Evaluated` (`insufficient_evidence`) otherwise.
2. **Key Exchange (`KEX-001`..`KEX-004`):** Detects legacy IKEv1, IKEv1 Aggressive Mode, weak DH groups (`MODP_768`, `MODP_1024`, `MODP_1536`, Group 1/2/5, NONE), and missing PFS evidence.
3. **SA Lifetime (`LIFE-001`):** Flags lifetimes `< 300s` or `> 86400s` when observed (e.g., IKEv1) or configured.
4. **Replay Protection (`REP-001`, `REP-002`):** Flags disabled config or duplicate/zero ESP/AH sequence numbers as `Inferred` (`potential`), and reports `Not Evaluated` for passive endpoint anti-replay verification.
5. **Protocol Visibility (`VIS-001`..`VIS-003`):** Flags absence of IPsec traffic, AH without ESP confidentiality, and adjacent non-IPsec traffic (`Inferred`).
6. **Metadata Exposure (`META-001`, `META-002`):** Reports unencrypted IKE Vendor ID fingerprinting and observable encrypted ESP packet-size variation.
7. **Configuration Completeness (`COV-001`):** Summarizes unverified key properties.

Every `FindingOut` includes:
- `finding_id`, `rule_id`, `severity` (`critical`, `high`, `medium`, `low`, `info`)
- `status` (`confirmed`, `potential`, `insufficient_evidence`)
- `assessment_status` (`Observed`, `Inferred`, `Not Evaluated`)
- `confidence_score` (`0.0`–`1.0`: `0.95`/`0.85` for Observed, `0.70`/`0.55` for Inferred, `0.0` for Not Evaluated)
- `title`, `description`, `recommendation`, `evidence_refs`, `rule_version`

### 3.6 Security Scoring (`scoring.py`, `policy.py`)
- Starts at `100` (`methodology_version = "1.0.0"`).
- Penalties for `confirmed` (`Observed`) findings: `critical = 30`, `high = 20`, `medium = 10`, `low = 4`, `info = 0`.
- `potential` (`Inferred`) findings apply `0.5 × severity_penalty` (`rounded`).
- `insufficient_evidence` (`Not Evaluated`) findings apply **`0` penalty**.
- Caps: `max_penalty_per_rule = 30`, `max_total_penalty = 100` (score clamped to `0`–`100`).
- `evidence_coverage`: fraction of 6 key fields (`ike.version`, `ike.encryption_algorithm`, `ike.integrity_algorithm`, `ike.dh_group`, `ipsec.pfs_enabled`, `ipsec.replay_protection`) with status `observed` or `configured`.
- `score_status` is `"provisional"` when `evidence_coverage < 0.70`, else `"complete"`.
- `risk_level`: `"critical"` (`score < 40` or confirmed critical finding), `"high"` (`score < 65` or confirmed high), `"medium"` (`score < 85` or confirmed medium), else `"low"`.

### 3.7 Optional ML Module (`backend/app/ml/`)
- Defines 18 statistical capture features without IPs/ports/filenames (`features.py`).
- `train.py` uses `StandardScaler` + `RandomForestClassifier` with `GroupShuffleSplit` on `session_id` to prevent session leakage.
- Currently **no trained model artifact is configured** in `data/models/`, so `predict.py` returns `available: false` (`"Model not configured"`) and the dashboard displays `ML traffic prediction: Not configured yet`.

### 3.8 HTML Report Generation (`backend/app/reporting/`)
- Generates one unified HTML assessment report (`report.html`) per completed analysis containing: metadata header, executive summary KPIs, protocol observations, score breakdown, findings table (with severity, `Observed`/`Inferred`/`Not Evaluated` basis, confidence, evidence, and recommendation), ML status, coverage gaps, and limitations/disclaimer.
- Separate executive vs. technical reports and PDF export are not implemented in this MVP.

## 4. API Design (`/api/v1`)

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Health check and parser/ML availability |
| `GET` | `/analyses` | List recent analyses |
| `GET` | `/analyses/samples` | List built-in demo sample captures |
| `POST` | `/analyses/demo` | Run live analysis on a built-in sample (`?sample_name=...`) |
| `POST` | `/analyses` | Upload `.pcap`/`.pcapng` and create/run analysis |
| `GET` | `/analyses/{analysis_id}` | Analysis status and metadata |
| `GET` | `/analyses/{analysis_id}/summary` | Capture overview (including IPs & packet counts), score, observations, ML status |
| `GET` | `/analyses/{analysis_id}/findings` | Findings list with optional `?severity=` and `?status=` filters |
| `GET` | `/analyses/{analysis_id}/traffic` | Traffic stats, flows, and timeline buckets |
| `GET` | `/analyses/{analysis_id}/report` | Serve or download (`?download=true`) generated HTML report |
| `DELETE` | `/analyses/{analysis_id}` | Delete analysis DB record, uploaded capture, and HTML report |

## 5. Data Model (`backend/app/db/models.py`)

- `analyses`: `id`, `original_filename`, `label`, `notes`, `stored_path`, `sha256`, `file_size`, `status`, `created_at`, `completed_at`, `parser_version`, `error_code`, `error_message`, `score`, `risk_level`, `score_status`, `evidence_coverage`, `methodology_json`, `report_path`
- `protocol_observations`: `id`, `analysis_id`, `field`, `value_json`, `status`, `source`, `evidence_json`
- `findings`: `id`, `finding_uid`, `analysis_id`, `rule_id`, `severity`, `status`, `assessment_status`, `confidence_score`, `title`, `description`, `recommendation`, `evidence_json`, `rule_version`
- `traffic_summaries`: `id`, `analysis_id`, `summary_json`
- `model_runs`: `id`, `analysis_id`, `model_name`, `model_version`, `prediction_json`, `metrics_reference`

## 6. Frontend Pages (`frontend/src/pages/`)

- **Overview (`OverviewPage.tsx`):** Inline upload & demo runner, API status, Security Score hero card with "Why this score", honest ML status + limitations note, Packet Accounting (`Total = IKE + ESP + AH + Other/non-IPsec`), charts, Findings table, and Recent Analyses history.
- **New Analysis (`NewAnalysisPage.tsx`):** Dedicated upload form with optional label, notes, and `lab_config` JSON input.
- **Analysis Results (`AnalysisResultsPage.tsx`):** Full score breakdown, IPs, ML details, and protocol observations table with provenance badges.
- **Findings (`FindingsPage.tsx`):** Filterable findings cards with expandable evidence and recommendations.
- **Traffic Analysis (`TrafficPage.tsx`):** Charts, size/IAT stats, and flow table.
- **Report (`ReportPage.tsx`):** Sandboxed HTML report preview and download button.

## 7. Error Handling (`backend/app/core/errors.py`)

Stable client error codes: `INVALID_FILE_TYPE`, `FILE_TOO_LARGE`, `EMPTY_CAPTURE`, `UNSUPPORTED_CAPTURE`, `PARSER_UNAVAILABLE`, `ANALYSIS_FAILED`, `REPORT_NOT_READY`, `ANALYSIS_NOT_FOUND`, `VALIDATION_ERROR`.

## 8. Testing Strategy & Definition of Done

- **Unit tests (`backend/tests/unit/`):** Parser/IKE/NAT-T/IPv6 decoding, evidence provenance, all 7 rule families (`Observed`/`Inferred`/`Not Evaluated` & confidence), scoring caps/provisional status, and ML feature schema + session split.
- **API tests (`backend/tests/api/`):** Health, upload validation, path traversal sanitization, delete cleanup, and `/analyses/samples` + `/analyses/demo`.
- **Integration tests (`backend/tests/integration/`):** End-to-end upload-to-HTML-report verification across all 3 sample captures including XSS escaping.
- **MVP Status:** All core MVP items are complete and verified (`21 passed` pytest tests; `tsc -b && vite build` passes).
- **Pending Items:** Controlled strongSwan testbed captures & labeled dataset, trained ML model artifact, PDF report export, async background job processing, and Alembic migrations.
