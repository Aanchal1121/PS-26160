# Lab Test Scenarios

1. **Strong IKEv2 + ESP Tunnel (`ikev2_aes_gcm_strong.pcap`):** Captures `IKE_SA_INIT` negotiating AES-GCM-256, PRF-SHA256, and DH Group 14 followed by ESP traffic.
2. **Legacy IKEv1 Aggressive Mode (`ikev1_weak_des_dh2.pcap`):** Captures IKEv1 Aggressive Mode with DES, MD5, DH Group 2, 48h SA lifetime, Vendor ID payload, and adjacent cleartext HTTP traffic.
3. **Encrypted ESP-Only NAT-T (`esp_only_capture.pcapng`):** Captures UDP/4500 encapsulated ESP without the initial IKE handshake, verifying that unobservable fields remain `unknown` and the score is marked `provisional`.
