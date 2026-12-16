# Coval Four-Phase Implementation Roadmap

Each phase produces a self-contained, runnable milestone verified by automated tests and device acceptance gates.

> **Doc Maintenance Convention**: Design specs (`architecture.md`, `security-pqc.md`, `connectivity-and-discovery.md`, `ui-design-system.md`) stay focused on architecture and rules; implementation progress is tracked solely in this roadmap and `PROJECT_STATUS.md`.

---

## Phase 1 — Unprivileged MVP Foundation (Completed)
**Goal**: End-to-end post-quantum encrypted LAN connection between Android (Tier 1) and Windows desktop with core daily features.
- [x] Shared Protobuf v3 schema (`coval.v1`) with strict `MAX_FRAME_BYTES` admission guards and `CapabilityManifest` / `CapabilityDelta` state machine.
- [x] Pure-Rust Post-Quantum `core-crypto` (`Ed25519 + ML-DSA-65` hybrid identity, `X25519 + ML-KEM-768` pairing + 6-digit SAS, `ChaCha20-Poly1305` replay-safe session cipher, atomic trust store).
- [x] `core-transport` with mDNS discovery (`_coval._udp.local.`), PQ QUIC (`X25519MLKEM768` via `rustls` + `aws-lc-rs`, zero `ring`), TLS-exporter-bound mutual PQ auth, concurrent non-blocking file chunk streams with SHA-256 & path-traversal sanitization, and clipboard echo-loop deduplication.
- [x] `apps/shared-ui` React/TS frontend + `apps/windows` Tauri v2 backend scaffold.
- [x] `apps/android` Tier 1 Kotlin/Compose app (`NotificationListenerService`, `ACTION_SEND` Share Hub receiver, Quick Settings Clipboard Tile, `connectedDevice` foreground service, Android 13–16 & OEM ROM Permission Doctor).

---

## Phase 1.5 — Default Connectivity Hardening & Native UI Overhaul (Active Priority Milestone)
**Goal**: Make the default **mobile hotspot / home Wi-Fi** pairing & connection flow rock-solid out of the box, fix portrait QR scanning, and rebuild both frontends to native **MD3E** and **WinUI 3 / Fluent 2** standards before advancing to Phase 2/3 media & input features.

- [ ] **Connectivity & Discovery Hardening** (see [`docs/connectivity-and-discovery.md`](connectivity-and-discovery.md)):
  - [ ] Windows & Android multi-NIC filtering (exclude WSL2, Hyper-V, VMware, Docker, TUN/VPN `198.18.0.0/15`, `100.64.0.0/10`; prioritize active physical Wi-Fi / Hotspot gateway subnets).
  - [ ] `QrPairingPayload` v2 (`ips[]` multi-candidate list + backward-compatible `host`) and Happy Eyeballs multi-IP race connect in `core-ffi` / Android.
  - [ ] Bidirectional QUIC dial fallback: Windows proactively dials discovered/Bluetooth-exchanged Android `ip:port` when inbound Windows UDP 47890 is blocked.
  - [ ] Windows Defender Firewall status check + `InfoBar` guided one-click UDP 47890/5353 inbound rule setup.
  - [ ] Android `NsdManager` serialized resolve queue (fixing `FAILURE_ALREADY_ACTIVE`), self-service filtering, and API 34+ `ServiceInfoCallback`.
  - [ ] Unify Android peer/connection state into Rust core (thin Kotlin OS adapter) and replace 500 ms `nativePollEvents()` polling with push-based JNI callbacks.
- [ ] **Portrait QR Scanning**:
  - [ ] Lock Android QR scanner to portrait orientation (`PortraitCaptureActivity` / `tools:replace="screenOrientation"`) and migrate toward embedded CameraX + MLKit/ZXing sheet.
- [ ] **Native UI/UX Redesign** (see [`docs/ui-design-system.md`](ui-design-system.md)):
  - [ ] **Android / Tablet (MD3E)**: Dynamic Color + Expressive shapes/typography/spring motion, `WindowWidthSizeClass` responsive Phone (`NavigationBar`) & Tablet (`NavigationRail` + two-pane) layouts, Hero connection card, modal SAS `BottomSheet`, streamlined 4-tab structure.
  - [ ] **Windows Desktop (WinUI 3 / Fluent 2)**: Mica/Acrylic backdrop, custom TitleBar, collapsible `NavigationView`, `InfoBar` diagnostics, Bento overview with selectable NIC QR card, Fluent `ContentDialog` SAS prompt, Light/Dark system theme parity.

**Verification Gate**: Real-device pairing on both mobile hotspot and home Wi-Fi succeeds within < 3s via portrait QR scan or mDNS without manual IP entry; `cargo test --workspace`, `pnpm test && pnpm build`, `./gradlew testDebugUnitTest assembleDebug` all pass.

---

## Phase 2 — Deep Windows Integration (Drive Mount, Virtual Webcam, SMS/Calls)
**Goal**: Make the phone feel natively mounted inside Windows Explorer and video-conferencing apps without custom `.sys` drivers.
- [x] `crates/core-vfs`: Chunked random-access VFS RPC protocol with directory metadata TTL cache, 128 KiB read-ahead, and conflict-safe writes.
- [x] Windows `WinFsp` (`P:\`) adapter & `MountOrchestrator` with automatic zero-driver fallback to authenticated loopback WebDAV + in-app Phone Drive explorer.
- [x] Android `MediaStore` `ContentObserver` (`ScreenshotMediaFilter`) for zero-tap screenshot push into Share Hub.
- [x] Opt-in SMS inbox/send, zero-SMS-permission notification OTP quick-copy (`OtpCodeExtractor`), contact search, and incoming call popup.
- [ ] Phone Webcam & Mic: WebRTC signaling in `coval.proto`, Android `CameraX` + `AudioRecord` (`camera|microphone` FGS), and Windows thin C++ `MFCreateVirtualCamera` COM DLL reading NV12 frames from shared memory.

**Verification Gate**: `cargo test --workspace` (including `coval-vfs` read-ahead, conflict-safe write, and loopback WebDAV tests), `pnpm test && pnpm build`, `./gradlew testDebugUnitTest assembleDebug`; remaining webcam gate: Windows MSVC `vcam-mf` COM DLL & Zoom/Teams/OBS camera detection.

---

## Phase 3 — Tier 1 Mirroring, Cross Control & WebRTC WAN / Web Client
**Goal**: Software-only remote control and cross-network reachability without ADB.
- [ ] Tier 1 Screen Mirroring: `MediaProjection` + `MediaCodec` H.264/HEVC WebRTC video stream + `AccessibilityService.dispatchGesture` + `BridgeInputMethodService` CJK text commit + lawful active-IME clipboard read.
- [ ] Cross Control (`WH_MOUSE_LL` / `WH_KEYBOARD_LL`): Screen-edge topology editor, Android floating cursor overlay, `Ctrl+Alt+Esc` emergency release + 800 ms heartbeat watchdog, plus phone-to-PC trackpad via `SendInput`.
- [ ] `deploy/relay`: One-click Cloudflare Worker WebSocket signaling + Docker Compose Coturn TURN relay.
- [ ] `apps/web`: Standalone Web emergency client compiled from `shared-ui` + `core-crypto` WASM + WebRTC + optional WebUSB ADB Tier 2 bootstrap.

**Verification Gate**: Disconnecting Wi-Fi during Cross Control automatically restores Windows mouse/keyboard within < 1s; Web emergency client connects through TURN relay with app-layer PQC handshake verified.

---

## Phase 4 — Tier 2 Hot-Plug Agent (`:shell-agent`)
**Goal**: Unlock isolated per-app virtual displays and hardware-level input whenever USB or Shizuku is present, without hurting Tier 1 reliability.
- [ ] `apps/android/shell-agent`: Standalone unprivileged-to-install DEX launched via `app_process` hosting `VirtualDisplay`, `InputManager.injectInputEvent`, background `IClipboard` listener, `AppWidgetHost` desktop streaming, and `TetheringManager.startTethering`.
- [ ] Windows USB hot-plug watcher: Detects connected USB debugging device, silently starts `:shell-agent` over USB, and promotes session via `CapabilityDelta`.
- [ ] Android one-tap Shizuku activation option + soak testing for hot-unplug and reboot fallback back to Tier 1.

**Verification Gate**: Unplugging USB while 3 streamed app windows are open cleanly closes only the streamed app windows while `P:\`, notifications, Share Hub, webcam, and Tier 1 Cross Control stay uninterrupted.
