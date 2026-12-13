# Folder Structure — AI-Powered IPsec VPN Protocol Analyzer

## 1. Actual Project Tree

*(Excludes `.git/`, `.venv/`, `node_modules/`, `dist/`, `__pycache__/`, `.pytest_cache/`, `tsconfig.tsbuildinfo`, runtime SQLite database files, and runtime files in `storage/uploads/` and `storage/reports/`.)*

```text
PS-26160/
├── backend/
│   ├── app/
│   │   ├── analyzer/
│   │   │   ├── __init__.py
│   │   │   ├── builtin_parser.py          # Pure-Python PCAP & PCAPNG packet parser
│   │   │   ├── evidence.py                # Provenance-tagged protocol observations
│   │   │   ├── flow_features.py           # Flow grouping, packet/IAT stats, timeline buckets
│   │   │   ├── ike_dissector.py           # IKEv1/IKEv2 and NAT-T payload dissector
│   │   │   ├── normalizer.py              # Parser backend selection & normalization
│   │   │   ├── parser_base.py             # CaptureParser interface & NormalizedPacket
│   │   │   ├── scapy_parser.py            # Optional Scapy parser wrapper
│   │   │   └── tshark_parser.py           # Optional tshark parser wrapper (shell=False)
│   │   ├── api/
│   │   │   ├── v1/
│   │   │   │   ├── endpoints/
│   │   │   │   │   ├── __init__.py
│   │   │   │   │   ├── analyses.py        # Upload, demo, list, summary, traffic, delete
│   │   │   │   │   ├── findings.py        # Filterable findings endpoint
│   │   │   │   │   ├── health.py          # API & parser/ML availability check
│   │   │   │   │   └── reports.py         # HTML report preview/download
│   │   │   │   ├── __init__.py
│   │   │   │   └── router.py              # Combines v1 routers
│   │   │   ├── __init__.py
│   │   │   └── deps.py                    # FastAPI DB & settings dependencies
│   │   ├── core/
│   │   │   ├── __init__.py
│   │   │   ├── config.py                  # Environment-driven Settings & safe defaults
│   │   │   ├── errors.py                  # Stable error codes & safe JSON handlers
│   │   │   └── logging_config.py          # Structured application logging
│   │   ├── db/
│   │   │   ├── __init__.py
│   │   │   ├── models.py                  # SQLAlchemy ORM models
│   │   │   └── session.py                 # SQLite engine & session factory
│   │   ├── ml/
│   │   │   ├── __init__.py
│   │   │   ├── evaluate.py                # Accuracy, macro F1, confusion matrix
│   │   │   ├── features.py                # 18 leak-free statistical capture features
│   │   │   ├── predict.py                 # Optional ML predictor (graceful unavailable mode)
│   │   │   └── train.py                   # Offline session-split training script
│   │   ├── reporting/
│   │   │   ├── templates/
│   │   │   │   └── report.html            # Autoescaped Jinja2 HTML report template
│   │   │   ├── __init__.py
│   │   │   └── render.py                  # HTML report renderer
│   │   ├── schemas/
│   │   │   ├── __init__.py
│   │   │   ├── analysis.py                # Analysis, score, ML, health, sample schemas
│   │   │   ├── finding.py                 # Security finding & basis/confidence schemas
│   │   │   ├── protocol.py                # Observation & evidence reference schemas
│   │   │   └── traffic.py                 # Flow, timeline, and traffic summary schemas
│   │   ├── security/
│   │   │   ├── rules/
│   │   │   │   ├── __init__.py
│   │   │   │   ├── algorithms.py          # Encryption & integrity policy checks
│   │   │   │   ├── configuration_completeness.py # Unknown-field coverage summary
│   │   │   │   ├── key_exchange.py        # IKEv1/IKEv2, Aggressive Mode, DH, PFS
│   │   │   │   ├── metadata_exposure.py   # Vendor ID & packet-size metadata checks
│   │   │   │   ├── protocol_visibility.py # IPsec presence, AH-only, non-IPsec traffic
│   │   │   │   ├── replay_protection.py   # Config & ESP/AH sequence anomaly checks
│   │   │   │   └── sa_lifetime.py         # SA lifetime policy checks
│   │   │   ├── __init__.py
│   │   │   ├── engine.py                  # Deterministic rule runner & basis/confidence mapping
│   │   │   ├── policy.py                  # Centralized versioned rule/scoring policy
│   │   │   └── scoring.py                 # 0-100 scoring, caps, provisional coverage logic
│   │   ├── services/
│   │   │   ├── __init__.py
│   │   │   ├── analysis_service.py        # End-to-end job orchestration & persistence
│   │   │   ├── assessment_service.py      # Rules + scoring + optional ML coordination
│   │   │   ├── capture_service.py         # Safe upload/sample storage & deletion
│   │   │   ├── protocol_service.py        # Parsing + flow summary + observations
│   │   │   └── report_service.py          # Managed HTML report persistence
│   │   ├── __init__.py
│   │   └── main.py                        # FastAPI app factory, CORS, lifespan DB init
│   ├── scripts/
│   │   ├── check_tshark.py                # Check optional tshark/scapy availability
│   │   └── generate_samples.py            # Generate sanitized demo captures in data/samples/
│   ├── tests/
│   │   ├── api/
│   │   │   └── test_analyses_api.py       # API validation, traversal, delete, demo tests
│   │   ├── integration/
│   │   │   └── test_analysis_pipeline.py  # End-to-end sample pipeline & XSS escaping tests
│   │   ├── unit/
│   │   │   ├── test_evidence.py           # Provenance & lab_config tests
│   │   │   ├── test_ml.py                 # ML schema, session split, unavailable fallback
│   │   │   ├── test_normalizer.py         # PCAP/PCAPNG, IKE, NAT-T, IPv6/AH parser tests
│   │   │   ├── test_scoring.py            # Score caps, unknown non-penalty, provisional tests
│   │   │   └── test_security_rules.py     # Rule accuracy & Observed/Inferred/Not Evaluated
│   │   └── conftest.py                    # Isolated temp DB & TestClient fixtures
│   ├── pyproject.toml
│   ├── requirements-dev.txt
│   └── requirements.txt
├── data/
│   ├── datasets/
│   │   ├── .gitkeep
│   │   └── README.md                      # Planned dataset provenance & split rules
│   ├── models/
│   │   └── .gitkeep                       # Optional ML model directory (empty by default)
│   ├── samples/
│   │   ├── esp_only_capture.pcapng        # Sanitized ESP-only NAT-T demo capture
│   │   ├── ikev1_weak_des_dh2.pcap        # Sanitized weak IKEv1 demo capture
│   │   └── ikev2_aes_gcm_strong.pcap      # Sanitized strong IKEv2 demo capture
│   └── README.md
├── docs/
│   ├── api.md
│   ├── dataset-methodology.md
│   ├── demo-script.md
│   ├── scoring-methodology.md
│   └── testing.md
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   │   ├── analyses.ts                # Typed API calls for analyses, demo, report
│   │   │   └── client.ts                  # Fetch wrapper & API error parsing
│   │   ├── components/
│   │   │   ├── charts/
│   │   │   │   └── TrafficCharts.tsx      # Recharts protocol donut & timeline bar charts
│   │   │   ├── common/
│   │   │   │   └── StatusBadge.tsx        # Severity, assessment basis & observation badges
│   │   │   ├── findings/
│   │   │   │   └── FindingCard.tsx        # Expandable finding card with evidence refs
│   │   │   └── layout/
│   │   │       └── AppShell.tsx           # Sidebar navigation & live API status indicator
│   │   ├── context/
│   │   │   └── AnalysisContext.tsx        # Shared active analysis ID & API health polling
│   │   ├── pages/
│   │   │   ├── AnalysisResultsPage.tsx    # Detailed summary, score, observations, ML status
│   │   │   ├── FindingsPage.tsx           # Filterable findings list
│   │   │   ├── NewAnalysisPage.tsx        # Advanced upload with label/notes/lab_config
│   │   │   ├── OverviewPage.tsx           # Main dashboard (upload, demo, cards, charts, table)
│   │   │   ├── ReportPage.tsx             # Sandboxed HTML report preview & download
│   │   │   └── TrafficPage.tsx            # Traffic stats, charts, and flow table
│   │   ├── types/
│   │   │   ├── analysis.ts
│   │   │   ├── finding.ts
│   │   │   └── traffic.ts
│   │   ├── utils/
│   │   │   ├── formatters.ts
│   │   │   └── severity.ts
│   │   ├── App.tsx
│   │   ├── index.css
│   │   ├── main.tsx
│   │   └── vite-env.d.ts
│   ├── index.html
│   ├── package-lock.json
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts
├── lab/
│   ├── scenarios/
│   │   └── README.md
│   ├── strongswan/
│   │   └── README.md
│   └── README.md                          # Planned controlled strongSwan testbed notes
├── storage/
│   ├── reports/
│   │   └── .gitkeep                       # Runtime HTML reports (ignored by Git)
│   ├── uploads/
│   │   └── .gitkeep                       # Runtime uploaded captures (ignored by Git)
│   └── .gitkeep
├── .env.example                           # Safe environment variable placeholders
├── .gitignore
├── architecture.md
├── design.md
├── folder-structure.md
└── README.md
```

## 2. Folder Responsibilities

- **`backend/app/`:** FastAPI modular monolith separating HTTP routes (`api/`), workflow coordination (`services/`), packet/IKE parsing (`analyzer/`), deterministic security checks & scoring (`security/`), SQLite ORM persistence (`db/`), HTML report rendering (`reporting/`), and optional ML scaffolding (`ml/`).
- **`backend/scripts/` & `backend/tests/`:** Helper scripts and pytest unit, API, and integration tests.
- **`frontend/src/`:** React + TypeScript + Vite dashboard pages, Recharts visualizations, typed API client, and shared context/layout components.
- **`data/`:** Contains 3 sanitized synthetic sample captures in `samples/`, plus `datasets/` and `models/` placeholders for future lab-captured ML training.
- **`storage/`:** Runtime directory for uploaded captures (`uploads/`) and rendered HTML reports (`reports/`); contents are git-ignored except `.gitkeep`.
- **`lab/`:** Documentation for a future controlled strongSwan testbed (no real keys or active lab environment currently included).
- **`docs/`:** Technical reference docs covering API endpoints, scoring methodology, dataset rules, testing commands, and demo walkthrough.
