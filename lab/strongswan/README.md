# strongSwan Lab Configuration Guidance

To generate ground-truth captures with known parameters:

1. Deploy two Linux peers running `strongswan-swanctl` on an isolated virtual bridge.
2. Create separate test profiles in `swanctl.conf` (using throwaway lab-only PSKs or test certificates never reused elsewhere):
   - **Strong IKEv2 profile:** `proposals = aes256gcm16-prfsha256-modp2048`, `esp_proposals = aes256gcm16-modp2048`.
   - **Weak legacy profile (for negative detection tests):** IKEv1 or legacy CBC/SHA1/DH-2 settings in an isolated lab.
3. Start `tcpdump -i <iface> -w capture.pcapng udp port 500 or udp port 4500 or proto 50 or proto 51` **before** initiating the tunnel so `IKE_SA_INIT` is captured.
4. Optionally export non-secret metadata (`mode`, `pfs_enabled`, `replay_protection`) as a JSON object for the `lab_config` upload parameter.
