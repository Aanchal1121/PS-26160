# Testing Guide

## Backend Tests (Pytest)

From `backend/`:

```bash
pytest -v
```

Coverage includes:
- **Unit (`tests/unit/`):** PCAP/PCAPNG parsing, IKEv1/IKEv2/NAT-T/IPv6/AH dissection, provenance separation, all 7 security rule families, scoring caps/provisional logic, and ML feature schema + session split.
- **API (`tests/api/`):** Health check, extension/size/empty/malformed validation, path traversal filename sanitization, and artifact deletion cleanup.
- **Integration (`tests/integration/`):** End-to-end upload, summary, findings, traffic, and XSS-safe HTML report verification across all files in `data/samples/`.

## Frontend Build Check

From `frontend/`:

```bash
npm run build
```
