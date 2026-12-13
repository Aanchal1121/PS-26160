# Demo Walkthrough Script

1. Start the backend (`uvicorn app.main:app --host 127.0.0.1 --port 8000`) and frontend (`npm run dev`).
2. Open `http://127.0.0.1:5173` and verify **Overview** shows API status `OK` and active parser.
3. Upload `data/samples/ikev2_aes_gcm_strong.pcap` via **New Analysis** -> show observed `AES_GCM_16-256`, `MODP_2048`, `low` risk, and `Observed` vs `Unknown` provenance badges.
4. Upload `data/samples/ikev1_weak_des_dh2.pcap` -> inspect **Findings** (`critical` DES, `high` Aggressive Mode, `high` DH Group 2, `medium` 48h lifetime, `potential` non-IPsec HTTP traffic) and **Traffic Analysis** charts.
5. Upload `data/samples/esp_only_capture.pcapng` -> demonstrate `provisional` score banner and `insufficient_evidence` findings when handshake is absent.
6. Open **Report** and download the standalone HTML assessment report.
