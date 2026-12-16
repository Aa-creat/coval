# Coval

**Coval** (*Covalent Link*) is an **unprivileged-first, post-quantum encrypted** cross-device collaboration suite for **Android ↔ Windows** (with a browser Web emergency client).

It combines the everyday ergonomics of OEM continuity suites (Share Hub staging tray, native Windows drive mounting, virtual webcam, rich notification sync/reply, Cross Control) with universal cross-brand compatibility, self-hostable WebRTC WAN traversal, and optional hot-plug USB/Shizuku enhancement — **without requiring ADB, Shizuku, or Root to stay running in daily life**.

---

## Core Design Principles

1. **Unprivileged-First (Tier 1 Always Ready)**: Daily collaboration uses standard Android permissions granted once (no wireless ADB resets after phone reboots, no OEM-only system signature engine required).
2. **Hot-Plug Progressive Enhancement (Tier 2 Optional)**: Plug in a USB cable (Windows auto-bootstraps via built-in ADB without typing pairing codes) or tap Shizuku to hot-upgrade into isolated virtual-display app streaming, zero-prompt screen capture, hardware input injection, background clipboard read, desktop widget streaming, and one-tap hotspot control. Unplug or reboot -> gracefully degrades back to Tier 1 with zero session breakage.
3. **Post-Quantum Cryptography From Day One**:
   - **Device Identity**: Hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204 Level 3). Compact `SHA3-256` fingerprints (`32 bytes`) fit clean QR pairing codes.
   - **Key Exchange**: Hybrid `X25519MLKEM768` (NIST FIPS 203 ML-KEM-768 + X25519) in QUIC TLS 1.3 (`rustls` + `aws-lc-rs`, zero `ring`) plus standalone `X25519 + ML-KEM-768` + `HKDF-SHA3-256` for SAS pairing and WebRTC app-layer PQC envelopes.
   - **Data Encryption**: 256-bit `ChaCha20-Poly1305` / `AES-256-GCM` (`128-bit` post-quantum security against Grover's algorithm).
4. **Zero Custom Windows Kernel Drivers**: Uses official signed WinFsp (`P:\` priority with in-app drag-and-drop & WebDAV fallback), Windows 11 22H2+ user-mode `MFCreateVirtualCamera`, and Win32 low-level hooks with hardware dead-man safety guards.

---

## Capability Tiers (Tier 1 vs Tier 2)

| Feature Pillar | Tier 1 (Zero ADB, Survives Reboot) | Tier 2 (Optional USB Auto-Bootstrap / Shizuku) |
| :--- | :--- | :--- |
| **1. File Transfer, Share Hub & Drive Mount** | **Full**: Share Hub tray (`ACTION_SEND`, floating bar, Quick Tile) + **WinFsp `P:\` drive** (in-app `CF_HDROP` & WebDAV fallback). | Auto-switches to high-speed USB transport track. |
| **2. Clipboard & Screenshot Sync** | **High**: Real-time `PC → Phone` sync; automatic photo/screenshot push via `MediaStore`; smooth `Phone → PC` via Share Hub, Quick Tile, or Bridge IME. | Full silent background `IClipboard` two-way sync. |
| **3. Notifications & Reply** | **Full**: `NotificationListenerService` with icons, progress, `RemoteInput` inline reply, and bidirectional dismiss. | Optional work-profile / dual-app notification aggregation. |
| **4. Screen Mirroring & App Streaming** | **Fallback**: `MediaProjection` + `MediaCodec` (per-session system prompt, full-screen or single-app) + Accessibility gestures + Bridge IME. | **Full App Streaming**: Zero-prompt capture, isolated `VirtualDisplay` per app window, `injectInputEvent`. |
| **5. Cross Control (Shared Mouse/Keyboard)** | **Software Ready**: Win32 `WH_MOUSE_LL`/`WH_KEYBOARD_LL` edge-crossing -> Android floating cursor + Accessibility + Bridge IME (`Ctrl+Alt+Esc` + 800ms watchdog). | Seamless switch to `injectInputEvent` hardware pointer/hover/scroll (penetrates `FLAG_SECURE` / games). |
| **6. Phone as Windows Webcam & Mic** | **Full**: `CameraX` + `AudioRecord` -> WebRTC -> user-mode `MFCreateVirtualCamera` COM source. | USB low-jitter transport priority. |
| **7. SMS, Contacts & Call Alerts** | **Full**: Opt-in standard runtime permissions for SMS inbox/OTP copy/send and incoming call popups. | No extra privilege needed. |
| **8. Desktop Widgets & Hotspot** | **Bounded**: Built-in status/Share Hub cards; 1-tap jump to Hotspot Settings + Wi-Fi Direct / `LocalOnlyHotspot` file sync. | Live `AppWidgetHost` streaming + direct `TetheringManager.startTethering`. |

---

## Monorepo Layout

```text
coval/
├── proto/                      # Shared Protobuf v3 contract (coval.v1)
├── crates/
│   ├── core-proto/             # Protobuf codegen, length-prefixed framing, CapabilityState
│   ├── core-crypto/            # Pure-Rust FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, Hybrid Identity, AEAD
│   ├── core-transport/         # mDNS LAN discovery, PQ QUIC (X25519MLKEM768), TLS-exporter auth, VFS/file streams
│   └── core-ffi/               # Cross-language facade (current: Android JNI; planned: UniFFI & WASM)
├── apps/
│   ├── shared-ui/              # React 19 + TypeScript + Vite UI (shared between Tauri & Web emergency client)
│   ├── windows/                # Tauri v2 desktop backend + Windows integrations
│   └── android/                # Kotlin + Jetpack Compose Tier 1 Android app (dev.coval.app)
└── docs/                       # Architecture, Post-Quantum Security, and 4-Phase Roadmap
```

---

## Local Build & Verification Commands

### Rust Shared Core
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo tree -p coval-crypto -p coval-transport | grep -E "fips203|fips204|aws-lc-rs|ring"
```

### Shared Frontend (`apps/shared-ui`)
```bash
pnpm --dir apps/shared-ui install
pnpm --dir apps/shared-ui test
pnpm --dir apps/shared-ui build
```

### Android App (`apps/android`)
```bash
cd apps/android
./gradlew testDebugUnitTest assembleDebug
```

### Windows Tauri Backend (`apps/windows/src-tauri`)
Requires Windows (or Linux with `webkit2gtk-4.1` system dev packages) after building `apps/shared-ui`:
```bash
cargo check --manifest-path apps/windows/src-tauri/Cargo.toml
```

---

## Documentation
- [System Architecture & OS Capability Boundaries](docs/architecture.md)
- [Default Connectivity & Discovery (Hotspot / Home Wi-Fi & Portrait QR)](docs/connectivity-and-discovery.md)
- [Cross-Platform UI/UX Design System (MD3E & WinUI 3)](docs/ui-design-system.md)
- [Post-Quantum Cryptography & Threat Model](docs/security-pqc.md)
- [Four-Phase Implementation Roadmap](docs/roadmap.md)
- [Project Status & Continuity](PROJECT_STATUS.md)
