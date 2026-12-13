# API Reference (`/api/v1`)

Base URL (local development): `http://127.0.0.1:8000/api/v1`

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | API health, active parser backend, `tshark`/`scapy` and ML model availability |
| `GET` | `/analyses` | List recent analyses |
| `GET` | `/analyses/samples` | List built-in sanitized sample captures for demo mode |
| `POST` | `/analyses/demo` | Run live analysis on a built-in sample capture (`?sample_name=...`) |
| `POST` | `/analyses` | Multipart upload (`file`, optional `label`, `notes`, `lab_config` JSON) |
| `GET` | `/analyses/{analysis_id}` | Analysis job status and metadata |
| `GET` | `/analyses/{analysis_id}/summary` | Normalized capture overview, observations, security score, and ML status |
| `GET` | `/analyses/{analysis_id}/findings` | Security findings (`?severity=` and `?status=` filters supported) |
| `GET` | `/analyses/{analysis_id}/traffic` | Flow statistics, packet size/IAT summaries, and timeline buckets |
| `GET` | `/analyses/{analysis_id}/report` | HTML report (`?download=true` for attachment download) |
| `DELETE` | `/analyses/{analysis_id}` | Delete DB record, uploaded capture, and generated HTML report |

## Error Codes

All handled errors return JSON `{ "error_code": "...", "message": "..." }` without stack traces:
`INVALID_FILE_TYPE`, `FILE_TOO_LARGE`, `EMPTY_CAPTURE`, `UNSUPPORTED_CAPTURE`, `PARSER_UNAVAILABLE`, `ANALYSIS_FAILED`, `REPORT_NOT_READY`, `ANALYSIS_NOT_FOUND`, `VALIDATION_ERROR`.
