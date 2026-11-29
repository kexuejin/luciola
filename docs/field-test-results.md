# Field test results — real cross-network WAN

## 2026-11-29: home Wi-Fi ↔ China Unicom cellular

- Peers: Mac mini on home Wi-Fi (`en1`) and Redmi K80 on China Unicom cellular (`rmnet_data7`).
- STUN mapped endpoints: Mac `36.250.121.57:44396`; Redmi `36.8.132.75:9168`.
- Full RFC 5780 mapping/filtering classification was not obtained on either side; both remain `Unknown`.
- Signaling: staging Worker `0.11.0-local.1-staging` through a temporary public tunnel because the carrier network could not reach `*.workers.dev` directly.
- Result: Firefly WAN session established as `relay_forwarded`; a unique 41-byte marker was received on the Mac peer and decoded byte-for-byte with the Redmi origin node id.
- Production retest: the final mobile build against production Worker `4c4b3292-7907-49dd-8da4-4fa05b972c54` repeated the same exact-marker relay transfer successfully.
- Final epoch-hardening retest: with server realignment preserved and a one-shot local epoch retry, marker `FIREFLY_WAN_FINAL_EPOCH_OK` again arrived byte-for-byte over `relay_forwarded`.
- Direct hole punch was not observed on this network profile. A 5-second punch window fell back to relay; a 30-second experiment timed out waiting for a peer route decision and was reverted.

| Profile | mapping | filtering | classification | punch outcome | relay used | notes |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| home Wi-Fi ↔ China Unicom cellular | Unknown | Unknown | Unknown | not observed | yes | exact marker over `relay_forwarded`; direct path still unverified |

Machine-readable records are in `field-records.jsonl` under labels `china-unicom-cellular-to-home-wifi-redmi` and `home-wifi-to-china-unicom-mac`.

The real-NAT / carrier-grade-NAT caveat remains: this row proves cross-network relay fallback and real content delivery, not `HolePunchedDirect`, throughput, long-term stability, or a second carrier/NAT profile.
