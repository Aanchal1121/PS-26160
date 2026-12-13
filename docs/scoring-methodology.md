# Security Scoring Methodology (`v1.0.0`)

The rule-based security score is a deterministic prioritization aid on a **0–100** scale (`backend/app/security/scoring.py` and `backend/app/security/policy.py`).

## Calculation

1. Start at **100**.
2. For each finding with status `confirmed`, subtract the configured severity penalty:
   - `critical`: 30
   - `high`: 20
   - `medium`: 10
   - `low`: 4
   - `info`: 0
3. For findings with status `potential`, subtract `50%` of the severity penalty.
4. For findings with status `insufficient_evidence`, subtract **0** (missing evidence never penalizes).
5. Enforce a per-rule cap (`30`) and total penalty cap (`100`).

## Evidence Coverage & Provisional Status

`evidence_coverage` measures the fraction of 6 key security properties (`ike.version`, `ike.encryption_algorithm`, `ike.integrity_algorithm`, `ike.dh_group`, `ipsec.pfs_enabled`, `ipsec.replay_protection`) whose status is `observed` or `configured`.

If `evidence_coverage < 0.70`, `score_status` is marked **`provisional`**. A high provisional score indicates no weaknesses were confirmed in the limited visible metadata—it does **not** prove the VPN is secure.

## Independence from ML

Optional ML traffic-pattern predictions are reported separately and never modify the security score.
