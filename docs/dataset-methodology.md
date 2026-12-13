# ML Dataset & Evaluation Methodology

The optional ML module (`backend/app/ml/`) classifies coarse encrypted traffic patterns (`interactive`, `bulk_transfer`, `streaming_like`, `icmp_like`) using capture-level packet size and inter-arrival time statistics.

## Safeguards

- **No identity leakage:** IP addresses, ports, SPIs, and filenames are excluded from `FEATURE_NAMES`.
- **Session-grouped split:** `train.py` uses `GroupShuffleSplit` keyed by `session_id` so packets from the same capture never appear in both training and test splits.
- **Honest limitations:** Traffic-pattern predictions are statistical estimates and do not decrypt ESP payloads or claim exact inner application identification.
- **Graceful fallback:** When no model artifact is present at `ML_MODEL_PATH`, the analyzer returns `available: false` (`"Model not configured"`) without fabricating predictions.

## Training the Baseline Model

```bash
cd backend
python -m app.ml.train
```
