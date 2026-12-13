# AI-Powered IPsec VPN Protocol Analyzer and Security Assessment Framework (SIH 26160)

An evidence-based IPsec VPN network security assessment framework that inspects authorized `.pcap` and `.pcapng` captures, extracts observable IKE, ESP, and AH protocol metadata, evaluates deterministic security rules with explicit provenance (`Observed`, `Inferred`, `Not Evaluated`), computes transparent risk scores, and presents findings and HTML reports through a React dashboard.

---

## 📌 Problem Statement

IPsec VPNs protect network traffic via authentication, integrity, and confidentiality, making misconfigurations or deprecated cryptographic choices difficult to audit once packet payloads are encrypted. Naive tools either fail when handshakes are absent or overclaim what can be known from encrypted ESP packets alone.

This project provides a defensive, reproducible capture analysis pipeline that:
- Separates **directly observed** protocol metadata from **inferred** indicators and **unverifiable (`Not Evaluated` / `unknown`)** properties.
- Never fabricates cryptographic algorithms, Tunnel/Transport mode, or application identities from encrypted ESP payloads.
- Links findings to frame-level evidence and actionable remediation recommendations.

---

## ✨ Implemented Features (MVP)

- **PCAP / PCAPNG Capture Intake & Validation:** Accepts `.pcap` and `.pcapng` uploads (up to `MAX_UPLOAD_SIZE_MB`, default 50 MB), rejects invalid extensions, empty files, and malformed captures, sanitizes filenames, and stores captures under server-generated IDs with SHA-256 hashes.
- **Built-in Pure-Python Parser & IKE Dissector:** Parses PCAP and PCAPNG captures without requiring external binaries (`tshark` and `scapy` remain optional backends). Identifies IKEv1/IKEv2 (UDP 500/4500), NAT-T keepalives/encapsulation, ESP (IP protocol 50 and UDP/4500), AH (IP protocol 51), and adjacent non-IPsec traffic; dissects unencrypted IKE SA proposals, transforms, DH groups, lifetimes, Notify payloads, and Vendor IDs.
- **Traffic & Flow Statistics:** Computes packet accounting (`Total = IKE + ESP + AH + Other/non-IPsec`), source/destination IP lists, packet size and inter-arrival time (IAT) statistics, per-flow summaries, observed SPIs, and time-series buckets.
- **Deterministic Security Rule Engine & Scoring:** Evaluates 7 rule modules (algorithms, key exchange/DH/PFS, SA lifetime, replay protection, protocol visibility, metadata exposure, and configuration completeness). Tags each finding as **`Observed`**, **`Inferred`**, or **`Not Evaluated`** with a `confidence_score`, `severity`, frame `evidence_refs`, and exact `recommendation`. Scores start at 100 with capped penalties; `Not Evaluated` findings never penalize, and low evidence coverage (`< 70%`) marks the score **`provisional`**.
- **Built-in Demo / Sample Analysis Endpoint:** Allows running the real parser, rule engine, scoring, and report pipeline against sanitized synthetic sample captures in `data/samples/` without uploading a file.
- **Interactive React Dashboard:** Dark-theme UI with inline capture upload, demo sample selector, packet accounting cards, Security Score card with "Why this score" breakdown, Recharts protocol/timeline charts, filterable findings view, flow table, and HTML report preview/download.
- **Single Standalone HTML Report:** Renders an autoescaped HTML security assessment report covering metadata, executive summary, protocol observations, score methodology, findings, ML status, coverage gaps, and limitations.
- **Optional ML Module (Graceful Unavailable Mode):** Provides a leak-free feature schema and offline session-grouped training pipeline (`backend/app/ml/`). When no trained model file exists, the API honestly returns `available: false` (`"Model not configured"`) without fabricating predictions.

---

## 🛠️ Technology Stack

| Layer | Technology |
|---|---|
| Backend API | Python 3.14, FastAPI, Pydantic, Uvicorn |
| Capture Parsing | Built-in pure-Python PCAP/PCAPNG + IKE dissector (optional `tshark` / `scapy` wrappers) |
| Data & ML | NumPy, scikit-learn, joblib (optional offline training & inference) |
| Database | SQLite via SQLAlchemy 2.x |
| Reporting | Jinja2 HTML template (`backend/app/reporting/templates/report.html`) |
| Frontend | React 18, TypeScript, Vite 6, React Router, Recharts, Lucide React |
| Testing | Pytest, FastAPI `TestClient` (`httpx`) |

---

## 🏗️ Architecture Summary

1. **Frontend (`frontend/`):** React + TypeScript dashboard communicating exclusively with `/api/v1` via Vite proxy (`/api` → `http://127.0.0.1:8000` in dev).
2. **API Layer (`backend/app/api/v1/`):** Validates uploads, serves analysis summaries, findings, traffic stats, demo samples, HTML reports, and deletion requests.
3. **Analyzer (`backend/app/analyzer/`):** Parses captures behind `CaptureParser`, computes flow/timeline stats, and builds provenance-backed `ProtocolObservation` records.
4. **Security Engine (`backend/app/security/`):** Runs deterministic rules (`algorithms`, `key_exchange`, `sa_lifetime`, `replay_protection`, `protocol_visibility`, `metadata_exposure`, `configuration_completeness`) and calculates the 0–100 score.
5. **Storage & Reporting (`backend/app/db/`, `backend/app/reporting/`):** Persists metadata, observations, findings, traffic summaries, and ML run status in SQLite, while storing uploaded captures and generated HTML reports in `storage/`.

See [architecture.md](architecture.md), [design.md](design.md), and [folder-structure.md](folder-structure.md) for full details.

---

## 🚀 Windows Setup & Run Commands (PowerShell)

### Prerequisites
- Python 3.10+ (tested on Python 3.14.5)
- Node.js 18+ and npm (tested on Node v24.16.0 / npm 11.6.3)

### 1. Backend Setup & Run (Terminal 1)

```powershell
cd C:\Users\LENOVO\PS-26160\backend
python -m venv --system-site-packages .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify API health at `http://127.0.0.1:8000/api/v1/health`.

### 2. Frontend Setup & Run (Terminal 2)

```powershell
cd C:\Users\LENOVO\PS-26160\frontend
npm install
npm run dev
```

Open **`http://127.0.0.1:5173`** in your browser.

---

## 🧪 Demo Samples (Sanitized Test Data)

The repository includes three **sanitized synthetic** sample captures in `data/samples/` (generated by `backend/scripts/generate_samples.py` using RFC 5737 / RFC 1918 addresses):

| Sample File | Scenario | Purpose |
|---|---|---|
| `ikev1_weak_des_dh2.pcap` | Weak IKEv1 Aggressive Mode + DES + MD5 + DH2 + 48h lifetime + HTTP | Demonstrates `Observed` critical/high findings, `Inferred` non-IPsec traffic, and score penalties |
| `ikev2_aes_gcm_strong.pcap` | Strong IKEv2 `IKE_SA_INIT` (AES-GCM-256, PRF-SHA256, MODP-2048) + ESP | Demonstrates clean negotiation parsing with `low` risk |
| `esp_only_capture.pcapng` | Encrypted UDP/4500 NAT-T ESP packets only (no IKE handshake) | Demonstrates `Not Evaluated` / `unknown` fields and `provisional` scoring |

You can run any sample directly from the Dashboard (**Run Demo Analysis**) or via `POST /api/v1/analyses/demo`.

---

## 🔌 API Endpoints (`/api/v1`)

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/v1/health` | API health, active parser backend, and optional module availability |
| `GET` | `/api/v1/analyses` | List recent analyses |
| `GET` | `/api/v1/analyses/samples` | List built-in sanitized demo sample captures |
| `POST` | `/api/v1/analyses/demo` | Run full analysis on a built-in sample (`?sample_name=...`) |
| `POST` | `/api/v1/analyses` | Upload `.pcap`/`.pcapng` capture (+ optional `label`, `notes`, `lab_config`) |
| `GET` | `/api/v1/analyses/{analysis_id}` | Read job status and capture metadata |
| `GET` | `/api/v1/analyses/{analysis_id}/summary` | Get capture counts, IPs, observations, score, and ML status |
| `GET` | `/api/v1/analyses/{analysis_id}/findings` | List findings (supports `?severity=` and `?status=` filters) |
| `GET` | `/api/v1/analyses/{analysis_id}/traffic` | Get packet size/IAT statistics, flows, and timeline buckets |
| `GET` | `/api/v1/analyses/{analysis_id}/report` | View or download (`?download=true`) the HTML report |
| `DELETE` | `/api/v1/analyses/{analysis_id}` | Delete database record, uploaded capture, and HTML report |

---

## ✅ Running Tests & Build Verification

```powershell
# Backend test suite (21 tests: unit, API, and integration)
cd C:\Users\LENOVO\PS-26160\backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend TypeScript check & production build
cd C:\Users\LENOVO\PS-26160\frontend
npm run build
```

---

## 📸 Screenshots

*Screenshots will be added here after capturing final dashboard views.*
- Overview Dashboard (Upload, Demo Runner, Security Score, Packet Accounting, Charts, Findings Table)
- Analysis Results & Protocol Observations
- HTML Assessment Report Preview

---

## ⚠️ Limitations & Pending Work

### Current Limitations
- **ESP payload cannot be decrypted:** Findings rely solely on observable outer packet metadata, unencrypted IKE negotiation headers/proposals (when captured), and optional user-supplied `lab_config`.
- **ML traffic prediction is not configured/trained yet:** No trained model artifact (`data/models/traffic_classifier.joblib`) is shipped; the UI and API explicitly report `ML traffic prediction: Not configured yet` / `Model not configured`.
- **Single HTML report output:** A single unified HTML report is generated per analysis (separate executive vs. technical reports and PDF export are not implemented).
- **Sanitized synthetic samples:** Current files in `data/samples/` are synthetic test captures, not real-world enterprise or strongSwan lab captures.

### Pending Work
- Real controlled **strongSwan** Linux lab testbed setup and captured labeled datasets (`data/datasets/`).
- Training and evaluating a real traffic-pattern ML model (`python -m app.ml.train` on real lab captures).
- Optional PDF report export, asynchronous background worker execution for large captures, and Alembic database migrations.
- Optional installation of `tshark` / `scapy` if external dissector backends are desired alongside the built-in pure-Python parser.
