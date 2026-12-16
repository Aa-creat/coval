# Coval Post-Quantum Security & Cryptography Specification

## 1. Threat Model

Coval defends against four concrete threats across local networks, USB links, and optional remote relays:
1. **Harvest-Now, Decrypt-Later (HNDL) Quantum Adversaries**: Passive network observers recording LAN Wi-Fi or WAN WebRTC/relay traffic today to decrypt later with cryptanalytically relevant quantum computers (CRQCs).
2. **Untrusted Signaling & TURN Relays**: Remote traversal servers may observe connection metadata or attempt active traffic tampering/MITM; they must never obtain plaintext keys or impersonate paired peers.
3. **Active Impersonation / Rogue LAN Peers**: An attacker on the same public/office Wi-Fi advertising a spoofed `_coval._udp.local.` mDNS record.
4. **Silent Replay / Echo Amplification**: Replaying previously captured control frames or triggering cross-device clipboard sync loops.

Coval **requires no central cloud account**. All device identities are self-sovereign, generated locally, and cryptographically pinned during pairing.

---

## 2. Cryptographic Suite (NIST FIPS 203 & FIPS 204 Hybrid)

Coval replaces classical-only `Ed25519` / `X25519` trust with **hybrid classical + post-quantum** primitives so a connection remains secure unless **both** classical and lattice assumptions fail simultaneously:

| Layer | Classical Component | Post-Quantum Component | Combined Security Guarantee |
| :--- | :--- | :--- | :--- |
| **Long-Term Identity & Mutual Auth** | `Ed25519` (`32 B` PK, `64 B` sig) | **`ML-DSA-65`** (NIST FIPS 204 Level 3, `1952 B` PK, `3309 B` sig) | Both signatures MUST verify (`fail-closed`). |
| **QUIC Transport Key Exchange** | `X25519` | **`X25519MLKEM768`** (NIST FIPS 203 ML-KEM-768 + X25519 hybrid) | Enforced via `rustls 0.23` + `aws-lc-rs` (`ring` banned). |
| **Pairing & WebRTC App-Layer KEM** | `X25519` ephemeral DH | **`ML-KEM-768`** (NIST FIPS 203) | Dual secrets combined via `HKDF-SHA3-256`. |
| **Hashing & KDF** | — | **`SHA3-256` + `HKDF-SHA3-256`** | `128-bit` PQ collision / `256-bit` preimage resistance. |
| **Symmetric AEAD** | — | **`ChaCha20-Poly1305` / `AES-256-GCM` (`256-bit` key)** | `128-bit` PQ security against Grover's search. |

---

## 3. Compact Fingerprints & QR Pairing Design

Because an `ML-DSA-65` public key is **1,952 bytes**, embedding raw keys directly into a QR code would make mobile camera scanning slow and fragile.

Instead, Coval computes a deterministic 32-byte identity fingerprint:
```text
DeviceFingerprint = SHA3-256( "coval-v1-id" || ed25519_pk[32] || mldsa65_pk[1952] )
```
- The QR code carries only the compact `QrPairingPayload` JSON/URI (~180 bytes total):
  - `ver`: protocol version (`1`)
  - `fp`: hex-encoded 32-byte `DeviceFingerprint`
  - `nonce`: 32-byte random pairing challenge
  - `host`, `port`, `device_name`
- Full `HybridPublicKey` (`Ed25519 + ML-DSA-65`) is exchanged over the encrypted session and **verified against the pinned `DeviceFingerprint`** before trusting.

---

## 4. Hybrid Pairing & SAS Binding (`X25519 + ML-KEM-768`)

During initial device pairing:
1. **Initiator** generates ephemeral `X25519` keypair `(sk_x_i, pk_x_i)` and `ML-KEM-768` encapsulation key `(dk_m, ek_m)` (`1184 B`).
2. **Responder** generates ephemeral `X25519` keypair `(sk_x_r, pk_x_r)`, runs `ML-KEM-768.Encaps(ek_m) -> (ct_m, ss_m)` (`1088 B` ciphertext), and returns `(pk_x_r, ct_m)`.
3. Both sides compute `ss_x = X25519(sk, peer_pk)` and `ss_m` (`32 B` each), plus full transcript digest:
   ```text
   transcript = SHA3-256( "coval-v1-pair" || fp_i || fp_r || nonce_i || nonce_r || pk_x_i || pk_x_r || ek_m || ct_m )
   ikm        = ss_x || ss_m
   tx_key     = HKDF-SHA3-256(salt=transcript, ikm=ikm, info="coval-v1-tx")
   rx_key     = HKDF-SHA3-256(salt=transcript, ikm=ikm, info="coval-v1-rx")
   sas_6digit = HKDF-SHA3-256(salt=transcript, ikm=ikm, info="coval-v1-sas")[0..4] % 1_000_000
   ```
4. Both users confirm the identical 6-digit SAS code on screen, and both sides pin each other's `HybridPublicKey` into `TrustedDeviceStore`.

---

## 5. Exporter-Bound Mutual Authentication Over QUIC

Every subsequent LAN/USB QUIC connection enforces:
1. **TLS 1.3 + `X25519MLKEM768` key exchange** (enforced at the `rustls` provider level; `ring` is completely excluded from the dependency tree).
2. **Channel Binding via TLS Exporter**: Both endpoints derive a 32-byte session binding secret from the TLS 1.3 handshake via `connection.export_keying_material(b"EXPERIMENTAL-coval-v1-quic-auth", &[])`.
3. **Dual Signature Challenge-Response**:
   - Peer A sends `AuthChallenge(nonce_a)` + its `HybridPublicKey`.
   - Peer B signs:
     ```text
     msg = "coval-v1-quic-auth" || tls_exporter[32] || nonce_a[32] || nonce_b[32] || fp_b[32] || fp_a[32]
     ```
     using **both** `Ed25519` and `ML-DSA-65` (`fips204::ml_dsa_65`).
   - Peer A verifies both signatures against Peer B's `HybridPublicKey` AND confirms `fp_b` exists in `TrustedDeviceStore` (unless explicit interactive pairing mode is active).
4. Any untrusted peer or single-algorithm tampering fails closed immediately before stream 0 processes application payloads.

---

## 6. Symmetric Envelope & Replay Protection (`PqSessionCipher`)

For WebRTC DataChannels and app-layer envelopes:
- **Nonce Layout (`12 bytes`)**: `[direction: 1 B (0x01 I->R, 0x02 R->I)] || [reserved: 3 B (0x00)] || [counter_be: 8 B]`.
- **Monotonic Anti-Replay**: Receiver maintains the highest authenticated counter (and rejects duplicate/regressing counters), preventing replay injection.
- **Buffer & Latency Hygiene**: Because `ML-DSA-65` signatures (`3,309 B`) and `ML-KEM-768` ciphertexts (`1,088 B`) are larger than classical frames, handshake frames pre-allocate 8 KiB buffers and run signature checks off the async network reactor where appropriate, while bulk data streams run exclusively on `ChaCha20-Poly1305` / TLS 1.3 symmetric keys at full NIC/USB wire speed.

---

## 7. Pure-Rust Cross-Platform Parity

`crates/core-crypto` depends exclusively on pure-Rust crates (`fips203`, `fips204`, `ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `sha3`, `hkdf`, `zeroize`) with **no CMake/OpenSSL NDK cross-compilation pitfalls**, enabling identical cryptographic verification across:
- Windows `x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc`
- Android `aarch64-linux-android` via `core-ffi` (JNI, migrating to UniFFI)
- Web browsers (`wasm32-unknown-unknown`) for the WebRTC emergency client
