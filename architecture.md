# Architecture — AI-Powered IPsec VPN Protocol Analyzer

## 1. Purpose

This document describes the implemented MVP architecture and planned extensions for **SIH 26160: AI-Powered IPsec VPN Protocol Analyzer and Security Assessment Framework**.

The system inspects uploaded or built-in sample `.pcap`/`.pcapng` captures (plus optional user-supplied `lab_config` metadata) to extract observable IPsec/IKE protocol properties, evaluate deterministic security rules, compute an evidence-coverage-aware score, and render a single standalone HTML assessment report.

## 2. Implemented vs. Planned Capabilities

| Capability | Status in Current Codebase |
|---|---|
| FastAPI REST API (`/api/v1`) & validation | **Implemented** (`backend/app/api/v1/`) |
| Built-in pure-Python PCAP/PCAPNG parser + IKEv1/IKEv2 dissector | **Implemented** (`builtin_parser.py`, `ike_dissector.py`) |
| Optional `tshark` / `scapy` parser adapters | **Implemented as adapters** (not installed on host; built-in parser runs by default) |
| Flow statistics, timeline buckets, and evidence provenance | **Implemented** (`flow_features.py`, `evidence.py`) |
| Deterministic 7-family security rules & transparent scoring | **Implemented** (`backend/app/security/`) |
| Demo / sample capture endpoint (`data/samples/`) | **Implemented** with 3 sanitized synthetic captures |
| SQLite persistence & managed file storage | **Implemented** (`backend/app/db/`, `storage/`) |
| React + TypeScript + Vite + Recharts dashboard | **Implemented** (`frontend/src/`) |
| Single HTML assessment report generator | **Implemented** (`backend/app/reporting/`) |
| ML inference wrapper & offline synthetic training pipeline | **Scaffolded**; no trained model artifact configured by default |
| Controlled strongSwan Linux lab & labeled dataset | **Planned / Pending** (`lab/` and `data/datasets/` contain documentation only) |
| PDF report export, async worker queue, Alembic migrations | **Planned / Pending** |

## 3. Non-goals and Limitations

- The application does **not** decrypt ESP payloads; findings rely on observable packet headers, unencrypted IKE negotiations, traffic metadata, and optional `lab_config`.
- It must not claim inner application identities (such as VoIP, email, or messaging apps) from encrypted ESP packets alone.
- Missing negotiation data (for example, ESP-only captures missing `IKE_SA_INIT`) is recorded as `unknown` / `Not Evaluated`, never guessed as secure or vulnerable.
- Built solely as a defensive analysis prototype for authorized captures and controlled testing.

## 4. High-level Architecture

```mermaid
flowchart TD
    U[User Browser] --> UI[React + TypeScript + Recharts Dashboard]
    UI -->|REST /api/v1| API[FastAPI Backend]
    API --> INTAKE[Capture Intake & Validation]
    INTAKE --> STORE[(SQLite + storage/uploads)]
    INTAKE --> PARSE[CaptureParser: Builtin / tshark / scapy]
    PARSE --> IKE[IKEv1/IKEv2 & NAT-T Dissector]
    IKE --> FLOW[Flow Features & Packet Accounting]
    IKE --> EV[Evidence & Provenance Extractor]
    EV --> RULES[7-Family Security Rules Engine]
    FLOW --> RULES
    RULES --> SCORE[Deterministic Scoring & Coverage]
    PARSE --> ML[Optional ML Predictor]
    SCORE --> DB[(SQLite Results)]
    ML --> DB
    DB --> REPORT[Single HTML Report Renderer]
    REPORT --> UI
    API --> UI
```

## 5. Implemented Components

### 5.1 React Dashboard (`frontend/src/`)
- Built with React 18, TypeScript, Vite 6, React Router, and Recharts.
- Provides `OverviewPage`, `NewAnalysisPage`, `AnalysisResultsPage`, `FindingsPage`, `TrafficPage`, and `ReportPage`.
- Displays upload & demo capture controls, packet accounting (`Total = IKE + ESP + AH + Other/non-IPsec`), Security Score with "Why this score", protocol/timeline charts, findings with `Observed`/`Inferred`/`Not Evaluated` chips and confidence, honest ML status (`Not configured yet` when unavailable), and sandboxed HTML report preview/download.
- Browser never parses raw PCAP bytes directly.

### 5.2 FastAPI Backend (`backend/app/`)
- Exposes versioned endpoints under `/api/v1` (`health`, `analyses`, `analyses/samples`, `analyses/demo`, `summary`, `findings`, `traffic`, `report`).
- Validates extensions (`.pcap`, `.pcapng`), empty files, maximum upload size (`MAX_UPLOAD_SIZE_MB`, default 50 MB), and optional `lab_config` JSON.
- Maps application errors to stable error codes (`app/core/errors.py`) without exposing stack traces.

### 5.3 Capture Parsing & IKE Dissection (`backend/app/analyzer/`)
- Wraps parsing behind `CaptureParser` (`parser_base.py`).
- Default `BuiltinCaptureParser` (`builtin_parser.py`) parses PCAP and PCAPNG natively in Python (Ethernet, VLAN, Raw IP, Loopback, Linux SLL/SLL2, IPv4/IPv6, UDP 500/4500, ESP proto 50, AH proto 51, TCP/ICMP/DNS/HTTP).
- `ike_dissector.py` decodes IKEv1/IKEv2 headers, NAT-T Non-ESP markers (`0x00000000`) and keepalives (`0xFF`), and unencrypted SA/Proposal/Transform/KE/Notify/VendorID payloads.
- `TsharkCaptureParser` uses `subprocess.run(..., shell=False)` with argument arrays when `tshark` is installed; `ScapyCaptureParser` wraps optional Scapy detection.

### 5.4 Flow Features & Evidence Extraction (`flow_features.py`, `evidence.py`)
- Computes per-flow records, unique `source_ips` / `destination_ips`, packet size and IAT statistics, and 16-bucket timelines.
- Produces `ProtocolObservation` records tagged with status (`observed`, `configured`, `inferred`, `unknown`, `not_applicable`) and source (`pcap`, `ike_parse`, `lab_config`).

### 5.5 Security Rules Engine & Scoring (`backend/app/security/`)
- Executes 7 deterministic rule modules (`algorithms`, `key_exchange`, `sa_lifetime`, `replay_protection`, `protocol_visibility`, `metadata_exposure`, `configuration_completeness`) configured via `policy.py`.
- Maps each finding to an assessment basis (`Observed`, `Inferred`, or `Not Evaluated`) and `confidence_score`.
- Computes a 0–100 score (`scoring.py`), capping per-rule (`30`) and total (`100`) penalties, applying zero penalty for `Not Evaluated` / `insufficient_evidence`, and marking `score_status = "provisional"` when `evidence_coverage < 0.70`.

### 5.6 Optional ML Classification Module (`backend/app/ml/`)
- `features.py` extracts 18 leak-free statistical features (packet size quantiles/mean/std, IAT stats, packet/byte rates, burstiness CV, direction ratio, ESP ratio).
- `train.py` and `evaluate.py` provide offline training with session-grouped splits (`GroupShuffleSplit`) and synthetic lab dataset generation for pipeline testing.
- `predict.py` checks `settings.ml_enabled` and `settings.ml_model_path`. When no model artifact exists, it returns `available: false` (`"Model not configured"`) and never alters the rule-based security score.

### 5.7 Storage & HTML Reporting (`backend/app/db/`, `backend/app/reporting/`)
- SQLite (`SQLAlchemy` ORM) stores `analyses`, `protocol_observations`, `findings`, `traffic_summaries`, and `model_runs`.
- Uploaded captures and generated HTML reports are stored as managed files in `storage/uploads/` and `storage/reports/` and deleted together on `DELETE /api/v1/analyses/{id}`.
- `render.py` renders a single unified Jinja2 HTML report (`report.html`) with strict HTML autoescaping.

## 6. Security & Privacy Controls

- Filenames are stripped of directory components and sanitized before display; disk filenames use server-generated UUID hex strings (`storage/uploads/{analysis_id}{ext}`).
- Path containment checks ensure uploaded captures and generated reports remain inside configured `upload_dir` and `report_dir`.
- `tshark` invocation uses argument arrays (`shell=False`) and timeouts.
- Jinja2 autoescaping prevents HTML/XSS injection via user labels or filenames in generated reports.
- Local services bind to `127.0.0.1` by default and CORS is restricted to configured localhost origins.
