# Data Directory

- `samples/`: Contains small, sanitized, synthetic or authorized sample captures (`*.pcap`, `*.pcapng`) using RFC 5737 / RFC 1918 test addresses only. Never commit sensitive or private packet captures.
- `datasets/`: Contains dataset provenance notes. Derived feature datasets are git-ignored by default.
- `models/`: Stores optional trained ML model artifacts (`traffic_classifier.joblib`). Large model binaries are git-ignored by default.
