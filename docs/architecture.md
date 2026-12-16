# Coval System Architecture

## 1. Design Philosophy: Unprivileged-First with Hot-Plug Enhancement

Existing Android ↔ PC collaboration suites split into two imperfect extremes:
- **OEM-locked continuity suites** rely on factory-signed system companion services (e.g., `/dev/uinput`, hidden `VirtualDeviceManager`, background `IClipboard` hooks) that silently vanish or degrade on third-party phones.
- **ADB-first suites** unlock rich app streaming on any phone, but force users to re-enable Wireless Debugging after every reboot, configure tricky OEM toggles (such as "USB Debugging (Security Settings)"), and troubleshoot background kills.

**Coval** solves this with a strict **two-tier capability model**:
- **Tier 1 (Unprivileged Always-On)**: Uses only standard Android APIs (`NotificationListenerService`, `AccessibilityService`, custom `InputMethodService`, `MediaProjection`, `CameraX`, `MediaStore`, `MANAGE_EXTERNAL_STORAGE`, `NsdManager`, `TileService`, `ACTION_SEND`). Once configured, permissions survive reboots.
- **Tier 2 (Optional Hot-Plug Agent)**: An isolated `:shell-agent` DEX module launched on demand via USB ADB (auto-bootstrapped by the Windows app with zero wireless pairing codes) or Shizuku. It exposes `VirtualDisplay` app streaming, `InputManager.injectInputEvent`, background `IClipboard`, `AppWidgetHost` streaming, and `TetheringManager`.

The transport and UI layers **never assume privileges**. Every session begins by exchanging a signed `CapabilityManifest` and reacts dynamically to `CapabilityDelta` messages.

---

## 2. Layered System Topology

```mermaid
flowchart TB
    subgraph Android["Android Client (Kotlin + Jetpack Compose)"]
        AUI["Dashboard / Permission & ROM Doctor / Share Hub Bar"]
        ASVC["Tier 1 Standard Services<br/>NotificationListener / Accessibility / Bridge IME / MediaProjection / CameraX / MediaStore / SMS"]
        AWEB["Google libwebrtc (Hardware MediaCodec Video/Audio)"]
        ACORE["Rust Shared Core (.so via JNI -> UniFFI)<br/>Single Source of Truth: PQ Identity / 3-Track Transport / State"]
        AAGENT["Tier 2 Optional :shell-agent (Standalone DEX)<br/>VirtualDisplay / injectInputEvent / IClipboard / AppWidget / Tethering"]
        AUI --> ASVC
        AUI --> ACORE
        ASVC --> ACORE
        ASVC --> AWEB
        AAGENT -. "Hot-plug Unix Socket on USB/Shizuku" .-> ACORE
    end

    subgraph Transport["3-Track Adaptive Transport (Post-Quantum E2EE)"]
        TLAN["Track 1: LAN Direct (mDNS + QUIC X25519MLKEM768)"]
        TUSB["Track 2: USB Direct (AOA2 / USB Tethering / ADB Forward)"]
        TWAN["Track 3: WAN Traversal (WebRTC ICE/DTLS + Self-Host Cloudflare/Docker TURN)"]
    end

    subgraph Windows["Windows Desktop Client (Tauri v2 + Rust)"]
        WUI["React/TS Desktop UI (shared-ui)"]
        WCORE["Rust Shared Core<br/>Trust Store / Capability Router / QUIC + WebRTC"]
        WFSP["WinFsp Drive Mount (P:\\) + In-App CF_HDROP & WebDAV Fallback"]
        WHOOK["Cross Control Engine (WH_MOUSE_LL / WH_KEYBOARD_LL / SendInput)"]
        WADB["Optional USB Auto-Bootstrap Watcher (Tier 2)"]
        WVCAM["Thin C++ Media Foundation Virtual Camera COM DLL (Shared Memory Ring)"]
        WUI <--> WCORE
        WCORE --> WFSP
        WCORE --> WHOOK
        WCORE --> WVCAM
        WADB -. "Auto-launches :shell-agent on USB attach" .-> WCORE
    end

    subgraph Web["Web Emergency Client (Reuses 90% of shared-ui)"]
        WEBUI["Browser SPA (WebRTC + WebCodecs + Optional WebUSB ADB Bootstrap)"]
    end

    ACORE <--> TLAN
    ACORE <--> TUSB
    ACORE <--> TWAN
    AWEB <--> TLAN
    AWEB <--> TWAN
    TLAN <--> WCORE
    TUSB <--> WCORE
    TWAN <--> WCORE
    TWAN <--> WEBUI
```

---

## 3. Dynamic Capability Negotiation & Graceful Degradation

```mermaid
sequenceDiagram
    participant W as Windows Desktop
    participant C as Rust Core (QUIC PQ)
    participant A as Android Tier 1 Service
    participant S as Android Tier 2 :shell-agent

    W->>C: Discover paired phone via mDNS / USB / Signaling
    C->>A: TLS 1.3 (X25519MLKEM768) + Exporter-Bound ML-DSA-65 Auth
    A->>C: CapabilityManifest (tier=1, vfs=true, share_hub=true, notif=true, webcam=true, screen=media_projection, input=a11y_ime)
    C->>W: Mount P:\ drive, activate Notifications, Share Hub, Clipboard, Webcam, Tier 1 Cross Control

    Note over W,S: Optional USB Plug-in (or Shizuku Activation)
    W->>S: Auto-push & start :shell-agent over USB ADB (no manual wireless code)
    S-->>A: Local Unix Socket handshake with ephemeral 256-bit token
    A->>C: CapabilityDelta (tier=2, screen=shell_virtual_display, input=shell_inject, clipboard_bg=true, widgets=host_streaming, tethering=shell_direct)
    C->>W: Unlock multi-window App Streaming & real Widgets without dropping active session

    Note over W,S: USB Unplug or Phone Reboot
    S--xA: Heartbeat timeout
    A->>C: CapabilityDelta (tier=1 fallback)
    C->>W: Close virtual-display windows only; P:\ drive, Notifications, Share Hub, Webcam continue uninterrupted
```

---

## 4. Three-Track Adaptive Transport

1. **Control & File Streams (LAN / USB)**:
   - Built on **QUIC (`quinn`)** with independent bidirectional/unidirectional streams.
   - Stream 0 carries length-prefixed Protobuf `Envelope` control frames (auth, capability manifests, notifications, clipboard, Share Hub metadata, heartbeats).
   - File transfers open dedicated QUIC streams (`FileTransferOffer` -> 64 KiB chunks -> incremental SHA-256 -> `FileTransferAck`). Large multi-gigabyte file copies **never induce head-of-line blocking** on Cross Control mouse packets or notifications.
2. **WAN / Browser Fallback**:
   - Uses WebRTC ICE/STUN/TURN (with optional self-hosted Cloudflare Worker signaling + Docker Coturn).
   - Maps QUIC channels onto negotiated WebRTC DataChannels: reliable ordered (`ctrl`, `vfs`) and partial-reliability low-latency (`input`), wrapped in an application-layer `X25519 + ML-KEM-768` + `ChaCha20-Poly1305` PQC envelope.
3. **Media Plane**:
   - WebRTC RTP/SRTP carrying hardware-encoded H.264/HEVC video (`MediaCodec` on Android, Media Foundation / D3D11 on Windows, WebCodecs in browsers) and Opus audio.

---

## 5. Windows Zero-Custom-Driver Integration Strategy

To eliminate EV driver signing overhead, OS upgrade fragility, and BSOD risk (unlike legacy suites that bundle 6–7 custom `.sys` drivers), Coval isolates Windows OS integration to signed user-mode primitives:

1. **Native Drive Mounting (`WinFsp` Priority)**:
   - Preferred path mounts the phone as a native drive letter (`P:\`) via the signed user-mode `WinFsp` framework (`winfsp-rs`).
   - Uses short-TTL metadata caching, 128 KiB asynchronous read-ahead, and streaming write-back so Windows Explorer thumbnail generation never stalls the UI.
   - **Zero-driver fallback**: If WinFsp is not installed, Coval seamlessly uses its built-in file browser (supporting native `CF_HDROP` drag-and-drop to/from Explorer) and a loopback WebDAV mount.
2. **Virtual Webcam (`MFCreateVirtualCamera`)**:
   - Uses Windows 11 22H2+ native user-mode `MFCreateVirtualCamera` backed by a tiny C++ Media Foundation COM source DLL registered once during installation (zero runtime UAC prompts).
   - Rust decodes incoming WebRTC frames to NV12 and writes them into a Named Shared Memory ring buffer consumed directly by the COM source.
3. **Cross Control & Dead-Man Safety Switch**:
   - *Technical note on Bluetooth HID*: Windows blocks non-driver user-mode applications from registering the Bluetooth GATT HID service UUID (`0x1812`), so Windows cannot directly emulate a standard BLE keyboard/mouse toward Android without custom kernel drivers.
   - Therefore, Tier 1 Cross Control intercepts Windows edge-crossing with `WH_MOUSE_LL` / `WH_KEYBOARD_LL` -> streams relative motion/keys over QUIC/WebRTC -> Android renders a low-latency `SYSTEM_ALERT_WINDOW` floating cursor and injects gestures via `AccessibilityService` + `BridgeInputMethodService`.
   - **Anti-lockout guarantee**: A hardcoded global emergency escape hotkey (`Ctrl+Alt+Esc`) and an **800 ms heartbeat watchdog** immediately unhook local input if the network stalls or the link drops.
   - Reverse control (**Phone trackpad controlling Windows**) uses native Windows `SendInput` (and optional Android `BluetoothHidDevice`), requiring zero drivers.

---

## 6. Android 13–16 & Multi-OEM Compatibility Architecture

1. **Strict Foreground Service Splitting**:
   - Base persistent connection runs under `foregroundServiceType="connectedDevice"`.
   - Screen mirroring starts an ephemeral `mediaProjection` service only while active (handling Android 14/15+ per-session consent and single-app capture gracefully).
   - Webcam streaming starts an ephemeral `camera|microphone` service only during active video calls.
2. **Permission & ROM Doctor**:
   - **Android 13+ Sideload Restricted Settings**: Automatically detects disabled Accessibility / Notification Listener toggles caused by sideload restrictions and guides users step-by-step to *App Info → ⋮ → Allow restricted settings*.
   - **OEM Battery & Background Matrix**: Deep links and tailored guidance for HyperOS/MIUI (Autostart, Battery No Restrictions, Background Pop-up Windows), ColorOS/OxygenOS/RealmeUI, OriginOS/FuntouchOS, Samsung OneUI, and stock AOSP.
   - **Tier 2 Only Prompts**: Checks for OEM "USB Debugging (Security Settings)" only if the user explicitly opts into Tier 2.
3. **Bridge IME (`BridgeInputMethodService`)**:
   - Enables direct CJK/UTF-8 text commit (`InputConnection.commitText`) from the Windows keyboard in Tier 1, and lawfully reads the active clipboard when focused as the foreground IME to facilitate Android → PC clipboard sync without ADB.
4. **Android State Unification & FFI Boundary**:
   - **Single Source of Truth**: `CovalForegroundService` acts strictly as a thin Android OS adapter (forwarding NSD, Bluetooth RFCOMM, and `ConnectivityManager` interface changes into the Rust core) rather than maintaining parallel peer/connection state in Kotlin.
   - **Push Callbacks Over Polling**: Replace the initial 500 ms `nativePollEvents()` polling loop with push-based JNI callbacks into Kotlin `StateFlow`, eliminating state drift and unnecessary background wakeups.
   - **FFI Evolution**: `crates/core-ffi` currently uses hand-written JNI + JSON (`android_jni.rs`) for minimal MVP/Phase 1.5 scope, and will migrate to typed **UniFFI** bindings before Phase 2/3 expands the surface (webcam, cross-control, mirroring).

---

## 7. Optional Future Extensibility (MCP Adapter)

Because all capabilities (files, clipboard, notifications, Tier 1/2 input, screen frame snapshots) route through `CapabilityManifest` and `coval.v1.Envelope` inside the Rust core, a local Model Context Protocol (MCP) server adapter can be exposed cleanly in future releases with explicit per-capability user consent.

---

## 8. Default Scenario Connectivity (Mobile Hotspot & Home Wi-Fi)

To guarantee out-of-the-box connection reliability when both PC and Android phone/tablet share a mobile hotspot or home Wi-Fi (see full specification in [`docs/connectivity-and-discovery.md`](connectivity-and-discovery.md)):

1. **Multi-NIC Filtering & Prioritization**: Both Windows and Android filter out virtual/tunnel adapters (`WSL`, `Hyper-V`, `VMware`, `Docker`, `Tailscale`, `Wintun`/`198.18.0.0/15`, `100.64.0.0/10`) and prioritize active physical Wi-Fi/Hotspot subnets.
2. **Multi-IP QR Pairing (`QrPairingPayload` v2) & Happy Eyeballs**: QR codes embed up to 4 prioritized candidate LAN IPs (`ips[]`) alongside backward-compatible `host`. Android sorts candidates by `/24` subnet affinity and races PQ QUIC connections concurrently.
3. **Bidirectional QUIC Dial & Firewall Self-Check**: When Windows Defender Firewall blocks inbound UDP `47890` on Public profiles (common on hotspots), Windows detects the missing rule via an actionable `InfoBar` prompt and proactively dials out to the Android peer's discovered IP:port once learned via mDNS or Bluetooth RFCOMM.
4. **Serialized Android NSD & Portrait QR**: `NsdManager.resolveService` runs through a single-threaded queue (with API 34+ `ServiceInfoCallback` support and self-service filtering), and QR scanning is locked to portrait orientation.

---

## 9. Cross-Platform UI Architecture (MD3E & WinUI 3)

Coval strictly separates shared Rust/transport core logic from platform-authentic UI shells (see [`docs/ui-design-system.md`](ui-design-system.md)):

- **Android & Tablet (`apps/android`)**: Follows **Material Design 3 Expressive (MD3E)** with Dynamic Color, Expressive shape scale (`28.dp` hero containers, pill/split CTAs), spring motion physics, `WindowWidthSizeClass` adaptive Phone (`NavigationBar`) / Tablet (`NavigationRail` + two-pane) layouts, and modal SAS `BottomSheet`.
- **Windows Desktop (`apps/shared-ui` + `apps/windows`)**: Follows **WinUI 3 / Fluent Design 2** with Mica/Acrylic window backdrop, custom draggable TitleBar, collapsible `NavigationView`, `InfoBar` network diagnostics, Bento overview with selectable NIC QR card, Fluent `ContentDialog` SAS confirmation, and automatic Light/Dark system theme parity.
