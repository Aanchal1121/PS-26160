# ML Datasets

This directory stores labeled flow/session feature tables generated from controlled testbed runs.

## Provenance and Split Policy

- Every row must record a `session_id` or `capture_id` and its traffic-pattern label (`interactive`, `bulk_transfer`, `streaming_like`, `icmp_like`).
- Train/test splits must group by `session_id` (`GroupShuffleSplit`) so packets or windows from the same capture never leak across train and test sets.
- Raw identifiers (IP addresses, ports, filenames, SPIs) are excluded from the model feature vector (`backend/app/ml/features.py`).
